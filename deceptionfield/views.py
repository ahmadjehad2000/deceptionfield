from datetime import timedelta
import json
import yaml

from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404, HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from .deliveries import move_delivery
from .models import Delivery, Finding, Observation, Sensor, Replay, Revision
from .services import change, enroll, operations, parse_manifest, placement, preview
from pydantic import TypeAdapter
from .contracts import Name
from .recovery import recovery_window
from . import access, canaries, evidence, intelligence
from .incidents import STATES
from .planning import compare_scenarios, test_exceptions
from .models import IntelApproval

NAV = [("Overview","/overview/"),("Findings","/"),("Observations","/observations/"),("Placements","/placements/"),
       ("Deployments","/deployments/"),("Fleet health","/fleet/"),("Destinations","/destinations/")]

def roles(user):
    return access.site_roles(user)


def role_of(request, site_id):
    role = roles(request.user).get(site_id)
    if role is None:
        raise Http404
    return role


def page(request, title, template, **data):
    return render(request,template,{"title":title,"nav":NAV,"grants":roles(request.user),**data})


def allowed(request):
    return Sensor.objects.filter(site_id__in=roles(request.user)).select_related("desired")


def history(sensor,key):
    result = []
    for rev in sensor.revision_set.order_by("-pk"):
        item = placement(rev,key)
        if item:
            result.append((rev,item))
    return result


def paged(request,query):
    return Paginator(query,30).get_page(request.GET.get("page"))


# An old bookmark filters findings by `disposition=reviewed`; 0028 mapped that state to acknowledged.
LEGACY_STATES = {"reviewed": "acknowledged"}


@login_required
def findings(request):
    grants = roles(request.user)
    base = Finding.objects.filter(evidence__sensor__site_id__in=grants).select_related("evidence__revision","evidence__sensor")
    fields = [("site","Site",grants,"evidence__sensor__site_id"),("audience","Audience",["public","restricted"],"evidence__audience"),
              ("rule","Rule",list(base.order_by().values_list("rule",flat=True).distinct()),"rule"),
              ("disposition","State",list(STATES),"disposition")]
    query = base
    filters = []
    for key,label,choices,lookup in fields:
        value = request.GET.get(key,"")
        if key == "disposition":
            value = LEGACY_STATES.get(value, value)
        filters.append((key,label,choices,value))
        if value:
            query = query.filter(**{lookup:value})
    term = request.GET.get("q","").strip()[:100]
    if term:
        expr = Q(title__icontains=term) | Q(evidence__placement__icontains=term)
        number = term.upper().removeprefix("DF-")
        if number.isdecimal() and len(number)<15:
            expr |= Q(pk=int(number))
        query = query.filter(expr)
    received = request.GET.get("sort") == "received"
    rows = paged(request,query.order_by("-evidence__ingested" if received else "-evidence__observed","-pk"))
    choice = request.GET.get("id","")
    selected = next((f for f in rows if str(f.pk)==choice),None) or next(iter(rows),None)
    item, past = {},[]
    if selected:
        obs = selected.evidence
        item = placement(obs.revision,obs.placement)
        past = history(obs.sensor,obs.placement)
    return page(request,"Findings","findings.html",rows=rows,selected=selected,filters=filters,
                item=item,past=past,term=term,received=received)


def _withhold_label(request, site_id, canary):
    """A token's label is not a viewer's to read (evidence.sees_labels): in a canary block it becomes None, and
    who a log event's caller was (the honey principal) is left out of its detail."""
    if canary and not evidence.sees_labels(roles(request.user).get(site_id)):
        canary["label"] = None
        if isinstance(canary.get("detail"), dict):
            canary["detail"] = {name: value for name, value in canary["detail"].items()
                                if name not in evidence.CALLER_FIELDS}


@login_required
def packet(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("evidence__revision", "evidence__sensor"),
                                pk=pk, evidence__sensor__in=allowed(request))
    data = intelligence.handoff(finding)
    _withhold_label(request, finding.evidence.sensor.site_id, data["canary"])
    name = f"INC-{finding.incident_id}-finding-{pk}-handoff.json"
    return JsonResponse(data, json_dumps_params={"indent": 2}, headers={
        "Cache-Control": "private, no-store", "Content-Disposition": f'attachment; filename="{name}"'})


@login_required
def intelligence_review(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("evidence__revision","evidence__sensor"),
                                pk=pk,evidence__sensor__in=allowed(request))
    obs = finding.evidence
    # Any one of the user's roles on the site counts (an MSSP analyst who is also a site engineer approves).
    analyst = access.acts_on(access.site_role_sets(request.user).get(obs.sensor.site_id, set()))
    try:
        config = intelligence.receiver(obs.sensor.site_id)
    except (ValueError, KeyError):
        config = None
    approval = IntelApproval.objects.filter(finding=finding).first()
    ticket = None
    preview = approval.bundle if approval else None
    if request.method=="POST":
        if not analyst or not config:
            raise PermissionDenied
        try:
            subject,actor,url,payload = signing.loads(request.POST["ticket"],salt="stix-approval",max_age=600)
            if (subject,actor,url)!=(pk,request.user.pk,config["collection"]):
                raise ValueError
        except (KeyError,ValueError,signing.BadSignature):
            return HttpResponseBadRequest("Preview expired or changed. Refresh the approval page.")
        IntelApproval.objects.get_or_create(finding=finding,defaults={"actor":request.user.username,
                                          "receiver":url,"bundle":payload})
        return redirect("intelligence",pk=pk)
    if not approval and analyst and config:
        preview = intelligence.bundle_for(finding)
        ticket = signing.dumps([pk,request.user.pk,config["collection"],preview],salt="stix-approval",compress=True)
    rows,truncated = intelligence.chronology(obs)
    response = page(request,"Evidence and intelligence","intelligence.html",finding=finding,obs=obs,
                    analysis=intelligence.assessment(obs),attribution=intelligence.attribution(obs),
                    rows=rows,truncated=truncated,ticket=ticket,
                    preview=json.dumps(preview,indent=2) if preview else None,approval=approval,
                    receiver=approval.receiver if approval else (config or {}).get("collection"))
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
def observations(request,pk=None):
    query = Observation.objects.filter(sensor__in=allowed(request)).select_related("revision","sensor")
    if pk:
        obs = get_object_or_404(query,pk=pk)
        canary = canaries.evidence(obs)
        _withhold_label(request, obs.sensor.site_id, canary)
        return page(request,"Observations","evidence.html",obs=obs,item=placement(obs.revision,obs.placement),
                    attribution=intelligence.attribution(obs,canary),canary=canary,
                    canary_kind=canaries.KIND_NAMES.get(canary["kind"]) if canary else None,
                    canary_rows=canaries.detail_rows(canary["detail"]) if canary else [],
                    sent_rows=evidence.detail_rows(obs.detail))
    term = request.GET.get("q","")[:100]
    if term:
        query = query.filter(Q(event_id__icontains=term)|Q(placement__icontains=term)|Q(action__iexact=term))
    return page(request,"Observations","observations.html",rows=paged(request,query.order_by("-observed","-pk")),term=term)


@login_required
def placements(request):
    items = []
    for s in allowed(request):
        seen = set()
        for rev in s.revision_set.order_by("-pk"):
            for item in rev.manifest["placements"]:
                if item["id"] in seen:
                    continue
                seen.add(item["id"])
                current = placement(s.desired,item["id"]) if s.desired and not s.retired else {}
                past = history(s,item["id"])
                links = Finding.objects.filter(evidence__sensor=s,evidence__placement=item["id"]).order_by("-pk")[:10]
                items.append((s,current or item,past,links,bool(current)))
    return page(request,"Placements","placements.html",items=items)


@login_required
def deployments(request,name=None):
    sensors = allowed(request).order_by("name")
    s = get_object_or_404(sensors,pk=name) if name else sensors.first()
    if not s:
        return page(request,"Deployments","deployments.html")
    role = role_of(request,s.site_id)
    ops = operations(s) if role in ("operator","engineer") else []
    if role=="engineer":
        ops = [o for o in ops if o in ("validate","plan","apply") and s.desired and not s.retired]
    source = yaml.safe_dump(s.desired.manifest,sort_keys=False) if s.desired else ""
    error, diff, ticket = "",None,""
    analysis = None
    scenarios = request.POST.get("scenarios", "")
    cases = request.POST.get("cases", "")
    if request.method == "POST":
        op = request.POST.get("operation","")
        simulation = op in ("compare-scenarios", "test-exceptions") and "plan" in ops
        if op not in ops and not simulation:
            raise PermissionDenied
        try:
            if op in ("plan","validate") or simulation:
                source = request.POST.get("source","")
                if int(request.POST.get("generation", "-1")) != s.generation:
                    raise ValueError("Deployment changed. Compare your draft with the current revision.")
                manifest = parse_manifest(source)
                if (manifest["site"],manifest["sensor"]) != (s.site_id,s.pk):
                    raise ValueError("Site or sensor does not match the deployment")
                if role=="engineer" and any(manifest[k]!=s.desired.manifest.get(k) for k in manifest if k not in ("placements","exceptions")):
                    raise PermissionDenied
                diff = preview(s,manifest) or "No changes"
                if simulation:
                    if int(request.POST.get("generation", "-1")) != s.generation:
                        raise ValueError("Deployment generation changed. Review the current manifest and preview again.")
                    analysis = (compare_scenarios(s, manifest, scenarios) if op == "compare-scenarios"
                                else test_exceptions(s, manifest, cases.strip() or None))
                    if not allowed(request).filter(pk=s.pk, generation=s.generation).exists():
                        analysis = None
                        raise ValueError("The deployment changed while evaluating. Reload and preview again.")
                else:
                    ticket = signing.dumps([s.pk,s.generation,request.user.pk,role,manifest],salt="plan",compress=True)
            else:
                generation = int(request.POST["generation"])
                manifest = None
                if op == "apply":
                    subject,generation,author,planned_role,manifest = signing.loads(request.POST["ticket"],salt="plan",max_age=600)
                    if (subject,author,planned_role) != (s.pk,request.user.pk,role):
                        raise ValueError("Preview belongs to another deployment")
                revision = request.POST.get("revision")
                change(s.pk,op,request.user.username,manifest,revision,generation)
                if op == "apply":
                    draft_key = "manifest-draft:" + s.pk
                    draft = request.session.get(draft_key)
                    try:
                        matching = draft and draft["generation"] == generation and parse_manifest(yaml.safe_dump(draft["manifest"])) == manifest
                    except ValueError:
                        matching = False
                    if matching:
                        request.session.pop(draft_key, None)
                return redirect("deployment",name=s.pk)
        except (ValueError,KeyError,Revision.DoesNotExist,signing.BadSignature,yaml.YAMLError) as exc:
            error = "Preview expired or invalid. Check the manifest and preview again." if op=="apply" else str(exc)[:400]
    reports=s.report.get("listeners",{})
    requested={} if s.retired or not s.desired else {l["id"]:l for l in s.desired.manifest["listeners"]}
    listeners=[(key,requested.get(key),reports.get(key)) for key in dict.fromkeys([*requested,*reports])]
    response = page(request,"Deployments","deployments.html",s=s,sensors=sensors,ops=ops,source=source,listeners=listeners,
                error=error,diff=diff,ticket=ticket,analysis=analysis,scenarios=scenarios,cases=cases,
                revisions=s.revision_set.order_by("-pk"),
                changes=s.change_set.order_by("-at")[:30],fresh=s.seen and s.seen>timezone.now()-timedelta(seconds=30))
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
@require_POST
def enrollment(request):
    site=request.POST.get("site","")
    if roles(request.user).get(site)!="operator":
        raise PermissionDenied
    try:
        name=TypeAdapter(Name).validate_python(request.POST.get("name"))
        group=TypeAdapter(Name).validate_python(request.POST.get("group","default"))
        token=enroll(site,name,group)
    except (ValueError,IntegrityError):
        return HttpResponseBadRequest("Choose an unused sensor ID with lowercase letters, numbers and hyphens.")
    return HttpResponse(token,content_type="application/octet-stream",headers={
        "Cache-Control":"no-store","Content-Disposition":f'attachment; filename="{name}.key"'})


@login_required
def delivery(request,name,destination):
    s = get_object_or_404(allowed(request),pk=name)
    from .targets import targets
    if destination not in targets(s.site_id, include_disabled=True):
        raise Http404
    jobs = s.observation_set.filter(delivery__destination=destination)
    rows = Delivery.objects.filter(kind="record",destination=destination,evidence__in=jobs).select_related("evidence").order_by("-pk")
    operator=roles(request.user).get(s.site_id)=="operator"
    if request.method=="POST":
        if not operator:
            raise PermissionDenied
        with transaction.atomic():
            job=get_object_or_404(rows.select_for_update(of=("self",)),pk=request.POST.get("job"),state="rejected")
            Replay.objects.create(delivery=job,actor=request.user.username,previous_reason=job.reason)
            if move_delivery(Delivery.objects.filter(pk=job.pk), "replay") != 1:  # Locked in rejected: always 1.
                raise Http404
        return redirect("delivery",name=name,destination=destination)
    try:
        metrics = recovery_window(rows, timezone.now(), request.GET.get("cutoff",""))
    except (ValueError, OverflowError):
        return HttpResponseBadRequest("Enter a past recovery start in UTC.")
    from .models import FleetSample
    minute = timezone.now().replace(second=0,microsecond=0)
    samples = {x.minute:x for x in FleetSample.objects.filter(sensor=s,destination=destination,
               minute__gt=minute-timedelta(minutes=15),minute__lte=minute)}
    history = [(at, samples.get(at)) for i in range(15) if (at := minute-timedelta(minutes=i))]
    return page(request,"Fleet health","delivery.html",history=history,s=s,destination=destination,rows=paged(request,rows.prefetch_related("replay_set")),
                operator=operator, metrics=metrics, cutoff=request.GET.get("cutoff",""))

