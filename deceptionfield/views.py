from .readiness import listener_rows
from datetime import timedelta
import json
from urllib.parse import urlencode
import yaml

from django.conf import settings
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
from .models import Delivery, Finding, Membership, Observation, Review, Sensor, Replay, Revision
from .navigation import scope
from .services import change, enroll, engineer_scope_ok, operations, parse_manifest, placement, preview
from pydantic import TypeAdapter
from .contracts import Name
from .recovery import recovery_window
from . import intelligence
from .planning import compare_scenarios, test_exceptions
from .models import IntelApproval, IntelReapproval

REVIEW_REASONS = ("Expected activity", "Escalated for investigation", "Insufficient context", "Follow-up required")


def roles(user):
    return dict(Membership.objects.filter(user=user).values_list("site_id","role"))


def page(request, title, template, **data):
    from .navigation import shell
    return render(request,template,{"title":title,**shell(request, title, roles(request.user)),**data})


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


@login_required
def findings(request):
    grants = roles(request.user)
    base = Finding.objects.filter(evidence__sensor__site_id__in=grants).select_related("evidence__revision","evidence__sensor")
    fields = [("site","Site",grants,"evidence__sensor__site_id"),("audience","Audience",["public","restricted"],"evidence__audience"),
              ("rule","Rule",list(base.order_by().values_list("rule",flat=True).distinct()),"rule"),
              ("disposition","Disposition",["open","reviewed"],"disposition")]
    query = base
    filters = []
    for key,label,choices,lookup in fields:
        value = scope(request, grants) if key == "site" else request.GET.get(key,"")
        filters.append((key,label,choices,value))
        if value:
            query = query.filter(**{lookup:value})
    term = request.GET.get("q","").strip()[:100]
    if term:
        expr = Q(title__icontains=term) | Q(evidence__placement__icontains=term)
        number = term.upper().removeprefix("RF-")
        if number.isdecimal() and len(number)<15:
            expr |= Q(pk=int(number))
        query = query.filter(expr)
    received = request.GET.get("sort") == "received"
    rows = paged(request,query.order_by("-evidence__ingested" if received else "-evidence__observed","-pk"))
    choice = request.GET.get("id","")
    if choice and (not choice.isascii() or not choice.isdigit() or len(choice) > 18):
        raise Http404
    selected = get_object_or_404(base, pk=choice) if choice else next(iter(rows),None)
    item, past, can_review = {},[],False
    if selected:
        obs = selected.evidence
        item = placement(obs.revision,obs.placement)
        past = history(obs.sensor,obs.placement)
        can_review = grants[obs.sensor.site_id] in ("analyst","operator")
    return page(request,"Findings","findings.html",rows=rows,selected=selected,filters=filters,
                item=item,past=past,term=term,can_review=can_review,received=received,reasons=REVIEW_REASONS,
                latest=selected.review_set.order_by("-pk").first() if selected else None)


@login_required
@require_POST
@transaction.atomic
def review(request,pk):
    finding = get_object_or_404(Finding.objects.select_for_update(of=("self",)).select_related("evidence__sensor"),
                                pk=pk,evidence__sensor__in=allowed(request))
    if roles(request.user)[finding.evidence.sensor.site_id] not in ("analyst","operator"):
        raise PermissionDenied
    status = request.POST.get("disposition")
    if status not in ("open","reviewed"):
        return HttpResponseBadRequest("Unknown disposition")
    reason = request.POST.get("reason")
    if reason not in REVIEW_REASONS:
        return HttpResponseBadRequest("Choose a review reason.")
    latest = finding.review_set.order_by("-pk").first()
    if request.POST.get("previous") != str(latest.pk if latest else 0):
        return HttpResponse("Another reviewer updated this finding. Return to the finding and refresh before reviewing.",status=409)
    if status != finding.disposition:
        finding.disposition = status
        finding.save(update_fields=["disposition"])
        Review.objects.create(finding=finding,actor=request.user.username,disposition=status,reason=reason)
    query = request.GET.copy()
    query["id"] = pk
    return redirect("/?"+query.urlencode()+"#inspector")


@login_required
def packet(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("evidence__revision", "evidence__sensor"),
                                pk=pk, evidence__sensor__in=allowed(request))
    obs = finding.evidence
    item = placement(obs.revision, obs.placement)
    data = {"schema": "deceptionfield.handoff/1", "finding": f"RF-{pk}", "disposition": finding.disposition,
            "rule": {"id": finding.rule, "version": finding.version, "explanation": finding.reason},
            "observation": {"event_id": obs.event_id, "site": obs.sensor.site_id, "sensor": obs.sensor_id,
                            "listener": obs.listener, "revision": obs.revision_id, "action": obs.action,
                            "outcome": obs.outcome, "observed": obs.observed.isoformat(), "ingested": obs.ingested.isoformat(),
                            "peer_topology": obs.peer_topology, "source": f"/observations/{obs.pk}/"},
            "placement": {"id": obs.placement, "audience": obs.audience, "owner_at_observation": item.get("owner")},
            "attribution": "Actor unknown. Shared addresses and copied references cannot establish identity.",
            "reviews": list(finding.review_set.order_by("pk").values("at","actor","disposition","reason"))}
    from .operations import route
    data["case"] = route(finding)
    data["case"]["latest"] = finding.caseupdate_set.order_by("-pk").values("reference","team","state","next_action","accepted","closure_reason","actor","at").first()
    data["assessment"] = intelligence.assessment(obs)
    data["session_lineage"] = str(obs.lineage) if obs.lineage else None
    return JsonResponse(data, json_dumps_params={"indent": 2}, headers={
        "Cache-Control": "private, no-store", "Content-Disposition": f'attachment; filename="RF-{pk}.json"'})


@login_required
def intelligence_review(request, pk):
    finding = get_object_or_404(Finding.objects.select_related("evidence__revision","evidence__sensor"),
                                pk=pk,evidence__sensor__in=allowed(request))
    obs = finding.evidence
    analyst = roles(request.user)[obs.sensor.site_id] in ("analyst","operator")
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
        with transaction.atomic():
            approval, created = IntelApproval.objects.select_for_update().get_or_create(finding=finding,defaults={
                "actor":request.user.username,"authorized_by":request.user,"receiver":url,"bundle":payload})
            if not created and approval.state == "reauthorize" and approval.receiver == url and approval.bundle == payload:
                approval.authorized_by, approval.state, approval.due = request.user, "queued", timezone.now()
                approval.detail = ""
                approval.save(update_fields=["authorized_by","state","due","detail"])
                IntelReapproval.objects.create(approval=approval,actor=request.user.get_username())
        return redirect("intelligence",pk=pk)
    if analyst and config and (not approval or approval.state == 'reauthorize' and approval.receiver == config['collection']):
        preview = approval.bundle if approval else intelligence.bundle_for(finding)
        ticket = signing.dumps([pk,request.user.pk,config["collection"],preview],salt="stix-approval",compress=True)
    rows,truncated = intelligence.chronology(obs)
    response = page(request,"Evidence and intelligence","intelligence.html",finding=finding,obs=obs,
                    analysis=intelligence.assessment(obs),rows=rows,truncated=truncated,ticket=ticket,
                    preview=json.dumps(preview,indent=2) if preview else None,approval=approval,
                    receiver=approval.receiver if approval else (config or {}).get("collection"))
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
def observations(request,pk=None):
    query = Observation.objects.filter(sensor__in=allowed(request)).select_related("revision","sensor")
    if (not pk or "site" in request.GET) and (site := scope(request, roles(request.user))):
        query = query.filter(sensor__site_id=site)
    if pk:
        obs = get_object_or_404(query,pk=pk)
        from ipaddress import ip_address
        from .network_labels import active_labels
        from .geography import country, SPECIAL
        address = ip_address(obs.peer) if obs.peer else None
        peer = str(getattr(address,"ipv4_mapped",None) or address) if address else None
        rules = active_labels([obs.sensor.site_id]).get(obs.sensor.site_id)
        code = country(peer) if peer else "unknown"
        return page(request,"Observations","evidence.html",obs=obs,item=placement(obs.revision,obs.placement),
                    network_label=rules.match(peer) if rules and peer else "", country_code=SPECIAL.get(code,code))
    related = request.GET.get("related", "")
    if related:
        from .activity import related_observations
        if not related.isascii() or not related.isdigit() or len(related) > 18:
            raise Http404
        query = related_observations(get_object_or_404(query, pk=related))
    term = request.GET.get("q","")[:100]
    if term:
        query = query.filter(Q(event_id__icontains=term)|Q(placement__icontains=term)|Q(action__iexact=term))
    return page(request,"Observations","observations.html",rows=paged(request,query.order_by("-observed","-pk")),term=term)


@login_required
def placements(request):
    items = []
    sensors = allowed(request)
    if site := scope(request, roles(request.user)):
        sensors = sensors.filter(site_id=site)
    for s in sensors:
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
    if not name and (site := scope(request, roles(request.user))):
        sensors = sensors.filter(site_id=site)
    s = get_object_or_404(sensors,pk=name) if name else sensors.first()
    if not s:
        return page(request,"Deployments","deployments.html")
    role = roles(request.user)[s.site_id]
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
                starter = request.POST.get("starter")
                if starter:
                    if role != "operator" or s.desired_id or op != "plan":
                        raise PermissionDenied
                    ports = {"http":8080, "ssh":2222, "tcp":8023, "https":8443}
                    if starter not in ports:
                        raise ValueError("Select a supported listener")
                    source = yaml.safe_dump(dict(schema_version=1,site=s.site_id,sensor=s.pk,assets={},
                        listeners=[dict(id=starter,protocol=starter,port=ports[starter])],placements=[],exceptions=[]),
                        sort_keys=False)
                manifest = parse_manifest(source)
                if (manifest["site"],manifest["sensor"]) != (s.site_id,s.pk):
                    raise ValueError("Site or sensor does not match the deployment")
                if role=="engineer" and not engineer_scope_ok(s.desired.manifest, manifest):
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
    listeners = listener_rows(s)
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
    rows = Delivery.objects.filter(destination=destination,evidence__in=jobs).select_related("evidence").order_by("-pk")
    operator=roles(request.user).get(s.site_id)=="operator"
    if request.method=="POST":
        if not operator:
            raise PermissionDenied
        with transaction.atomic():
            job=get_object_or_404(rows.select_for_update(of=("self",)),pk=request.POST.get("job"),state="rejected")
            Replay.objects.create(delivery=job,actor=request.user.username,previous_reason=job.reason)
            job.state,job.reason,job.due="queued","",timezone.now()
            job.save(update_fields=["state","reason","due"])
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
