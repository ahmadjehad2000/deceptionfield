from datetime import timedelta

from django import forms
from django.db import transaction
from django.conf import settings
from .services import placement
from django.contrib.auth.decorators import login_required
from django.db.models import Case, CharField, Count, Exists, F, Func, JSONField, IntegerField, OuterRef, Q, Subquery, Value, When
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Coalesce, Concat, NullIf
from django.http import Http404
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .activity import related_observations, nearest_activity
from .contracts import CAPABILITIES
from .policy import finding_rule
from .models import CaseUpdate, Commission, Delivery, EvidenceHold, Finding, Site
from .navigation import queue_url, remember, scope
from .operations import route, update_case
from .jira import case_context
from .views import page, paged, roles


def destination_name(job):
    config = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
    if config.get("wazuh_readback") or job.destination.lower() == "wazuh":
        return "Wazuh"
    return job.destination


def headline(finding, marked, receipt=None):
    site = finding.evidence.sensor.site_id.capitalize()
    if marked:
        if receipt:
            return f"{site} commissioning check reached {destination_name(receipt)}"
        return f"{site} commissioning retrieval recorded"
    if finding.rule == "restricted-retrieval":
        return f"Restricted {site} reference retrieved"
    return finding.title


POLICY_EXAMPLES = (
    ("Restricted reference served", "served", "restricted", ""),
    ("Marked restricted reference served", "served", "restricted", ""),
    ("Expired reference", "expired", "restricted", ""),
    ("Public reference served", "served", "public", ""),
    ("SSH connection accepted", "accepted", "", ""),
    ("Active matching exception", "served", "restricted", "approved"),
)


STATES = (("awaiting", "Awaiting acceptance"), ("active", "Active investigations"),
          ("closed", "Closed cases"), ("commissioning", "Commissioning checks"))


def describe_records(records):
    receipts = Delivery.objects.filter(evidence_id__in=[r.evidence_id for r in records if r.marked],
        verified__isnull=False, destination=F("evidence__commission__destination")).select_related("target")
    by_event = {job.evidence_id: job for job in receipts}
    for record in records:
        record.label = headline(record, record.marked, by_event.get(record.evidence_id))
        if record.marked:
            default_team = placement(record.evidence.revision, record.evidence.placement).get("owner") or "Placement owner"
        else:
            default_team = settings.CONFIG.get("triage_teams", {}).get(record.evidence.sensor.site_id, "SOC triage")
        record.owner = record.team or default_team
        record.group = STATES[record.priority][1]


def search_cases(query, term):
    # Resolve the historical owner from the observation's deployed manifest.
    variables = Func(F("evidence__placement"),
                     function="jsonb_build_object", output_field=JSONField(),
                     template="jsonb_build_object('key', %(expressions)s)")
    owner_entry = Func(F("evidence__revision__manifest__placements"), Value("$[*] ? (@.id == $key)"),
                       variables, function="jsonb_path_query_first", output_field=JSONField())
    owner = Coalesce(NullIf(KeyTextTransform("owner", owner_entry), Value("")), Value("Placement owner"), output_field=CharField())
    triage = Case(*[When(evidence__sensor__site_id=k, then=Value(v)) for k,v in settings.CONFIG.get("triage_teams", {}).items()],
                  default=Value("SOC triage"), output_field=CharField())
    receipts = Delivery.objects.filter(evidence_id=OuterRef("evidence_id"), verified__isnull=False,
                                        destination=F("evidence__commission__destination"))
    legacy = [name for name,cfg in settings.CONFIG.get("destinations", {}).items() if cfg.get("wazuh_readback")]
    wazuh = (Q(destination__iexact="wazuh") | Q(target__isnull=True, destination__in=legacy)
             | (Q(target__config__has_key="wazuh_readback") & ~Q(target__config__wazuh_readback__in=["", None, False])))
    receipts = receipts.annotate(display=Case(When(wazuh, then=Value("Wazuh")), default=F("destination"), output_field=CharField()))
    query = query.alias(receipt_name=Subquery(receipts.values("display")[:1]),
                        display_team=Coalesce("team", Case(When(marked=True, then=owner), default=triage), output_field=CharField()))
    site = F("evidence__sensor__site_id")
    label = Case(When(marked=True, receipt_name__isnull=False, then=Concat(site, Value(" commissioning check reached "), F("receipt_name"))),
                 When(marked=True, then=Concat(site, Value(" commissioning retrieval recorded"))),
                 When(rule="restricted-retrieval", then=Concat(Value("Restricted "), site, Value(" reference retrieved"))),
                 default=F("title"), output_field=CharField())
    match = Q(display_headline__icontains=term) | Q(display_team__icontains=term) | Q(title__icontains=term) | Q(evidence__placement__icontains=term)
    number = term.upper().removeprefix("RF-")
    if number.isascii() and number.isdigit() and len(number) < 19:
        match |= Q(pk=int(number))
    return query.alias(display_headline=label).filter(match)


class CaseTransitionForm(forms.Form):
    previous = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    team = forms.CharField(label="Receiving team",max_length=120)
    reference = forms.CharField(label="Receiving queue reference",max_length=120,required=False)
    state = forms.ChoiceField(choices=[(s,s.title()) for s in ("assigned","accepted","failed","closed")])
    next_action = forms.CharField(max_length=240)
    closure_reason = forms.CharField(max_length=240,required=False)

    def clean(self):
        values = super().clean()
        if values.get("state") == "closed" and not values.get("closure_reason"):
            self.add_error("closure_reason","Record the outcome before closing the case.")
        return values


class HoldForm(forms.Form):
    days = forms.IntegerField(min_value=1)
    reason = forms.CharField(max_length=240)


def record_case_or_hold(request, finding):
    site = finding.evidence.sensor.site_id
    latest = finding.caseupdate_set.order_by("-pk").first()
    info = route(finding)
    fields = ("team","reference","state","next_action","closure_reason")
    initial = {k:getattr(latest,k) for k in fields} if latest else dict(team=info["team"],state="assigned")
    initial["previous"] = latest.pk if latest else 0
    action = request.POST.get("action")
    form = CaseTransitionForm(request.POST if action=="case" else None,initial=initial)
    hold_form = HoldForm(request.POST if action=="hold" else None, prefix="hold")
    if action=="case" and form.is_valid():
        values = form.cleaned_data.copy()
        try:
            update_case(finding,values.pop("previous"),values,request.user.get_username())
            return redirect("soc-case",pk=finding.pk)
        except ValueError as exc:
            form.add_error(None,str(exc))
    if action=="hold" and hold_form.is_valid():
        ceiling = int(settings.CONFIG.get("hold_max_days",{}).get(site,30))
        days = hold_form.cleaned_data["days"]
        if days>ceiling:
            hold_form.add_error("days",f"Site limit is {ceiling} days.")
        else:
            with transaction.atomic():
                Site.objects.select_for_update().get(pk=site)
                locked = get_object_or_404(Finding.objects.select_for_update(),pk=finding.pk)
                hold, _ = EvidenceHold.objects.get_or_create(finding=locked,defaults=dict(until=timezone.now(),reason="",actor=""))
                hold.until = max(hold.until,timezone.now()+timedelta(days=days))
                hold.actor=request.user.get_username()
                hold.reason=hold_form.cleaned_data["reason"]
                hold.save()
            return redirect("soc-case",pk=finding.pk)
    return page(request,info["key"],"soc_case.html",finding=finding,info=info,latest=latest,form=form,hold_form=hold_form,
                history=finding.caseupdate_set.order_by("-pk")[:50],hold=EvidenceHold.objects.filter(finding=finding,until__gt=timezone.now()).first(),
                writable=True)


class DecisionForm(forms.Form):
    previous = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    team = forms.CharField(max_length=120, label="Receiving team")
    next_action = forms.CharField(max_length=240, label="Next action")
    closure_reason = forms.CharField(max_length=240, label="Closure reason")

    def __init__(self, action, *args, **kwargs):
        super().__init__(*args, **kwargs)
        fields = {"accept": (), "next": ("next_action",), "transfer": ("team", "next_action"), "close": ("closure_reason",)}
        for key in tuple(self.fields):
            if key != "previous" and key not in fields[action]:
                del self.fields[key]


@login_required
@require_http_methods(["GET", "POST"])
def cases(request, pk=None):
    grants = roles(request.user)
    site = scope(request, grants)
    base = Finding.objects.filter(evidence__sensor__site_id__in=grants).select_related("evidence__sensor", "evidence__revision")
    selected = get_object_or_404(base, pk=pk) if pk else None
    if selected and site and site != selected.evidence.sensor.site_id:
        if "site" in request.GET:
            raise Http404
        site = selected.evidence.sensor.site_id
    remember(request, "Cases", site)
    query = base.filter(evidence__sensor__site_id=site) if site else base
    updates = CaseUpdate.objects.filter(finding=OuterRef("pk")).order_by("-pk")
    marked = Commission.objects.filter(evidence=OuterRef("evidence_id"), revision_id=OuterRef("evidence__revision_id"),
                                       placement=OuterRef("evidence__placement"))
    query = query.annotate(case_state=Subquery(updates.values("state")[:1]), changed=Subquery(updates.values("at")[:1]),
                           team=Subquery(updates.values("team")[:1]), marked=Exists(marked))
    term = request.GET.get("q", "").strip()[:240]
    query = query.annotate(priority=Case(When(marked=True, then=Value(3)), When(case_state="closed", then=Value(2)),
                                         When(case_state="accepted", then=Value(1)), default=Value(0), output_field=IntegerField()),
                           activity=Coalesce("changed", "evidence__observed")).order_by("priority", "-activity", "-pk")
    if term:
        query = search_cases(query, term)
    counts = dict(query.order_by().values_list("priority").annotate(total=Count("pk")))
    state = request.GET.get("state", "")
    for index, (code, label) in enumerate(STATES):
        if code == state:
            query = query.filter(priority=index)
    options = [(code, label, counts.get(index, 0)) for index, (code, label) in enumerate(STATES)]
    rows = paged(request, query)
    records = list(rows)
    describe_records(records)
    if not selected and records:
        selected = records[0]
    context = dict(state=state, options=options, all_count=sum(counts.values()), capabilities=CAPABILITIES,
                   policy_examples=[(label, finding_rule(outcome, audience, exception) or "Observation only")
                                    for label, outcome, audience, exception in POLICY_EXAMPLES], rows=rows, records=records, term=term, explicit=bool(pk), selected=selected)
    if request.method == "POST" and not pk:
        raise Http404
    if selected:
        obs = selected.evidence
        info = route(selected)
        latest = selected.caseupdate_set.order_by("-pk").first()
        check = Commission.objects.filter(evidence=obs, revision_id=obs.revision_id, placement=obs.placement).first()
        job = Delivery.objects.filter(evidence=obs, destination=check.destination).select_related("target").first() if check else None
        receipt = job if job and job.verified else None
        writable = grants[obs.sensor.site_id] in ("analyst", "operator")
        action = request.POST.get("action")
        mode = request.GET.get("mode", "")
        form = None
        if request.method == "POST":
            if not writable:
                raise PermissionDenied
            if action in ("case", "hold"):
                return record_case_or_hold(request, selected)
            if action not in ("accept", "next", "transfer", "close") or check:
                raise PermissionDenied
            mode = action
            form = DecisionForm(action, request.POST)
            if form.is_valid():
                previous = form.cleaned_data["previous"]
                before = get_object_or_404(selected.caseupdate_set, pk=previous) if previous else None
                accepted = before and before.accepted and before.state != "closed"
                if (action == "accept" and (accepted or before and before.state == "closed")) or (action != "accept" and not accepted):
                    form.add_error(None, "This action is unavailable for the selected case state.")
                else:
                    values = dict(team=info["team"] if not before else before.team, reference=before.reference if before else "",
                                  state="accepted", next_action=before.next_action if before else "Triage the retrieval", closure_reason="")
                    if action == "transfer":
                        values.update(state="assigned", reference="")
                    elif action == "close":
                        values["state"] = "closed"
                    values.update({k:v for k,v in form.cleaned_data.items() if k != "previous"})
                    if action == "transfer" and values["team"] == before.team:
                        form.add_error("team", "Choose a different receiving team.")
                    else:
                        try:
                            update_case(selected, previous, values, request.user.get_username())
                            return redirect(request.path + queue_url(request, "Cases").removeprefix("/cases/"))
                        except ValueError as exc:
                            form.add_error(None, str(exc))
        elif mode in ("next", "transfer", "close") and writable and latest and latest.accepted and latest.state != "closed" and not check:
            form = DecisionForm(mode, initial={"previous": latest.pk})
        acceptance = selected.caseupdate_set.filter(accepted=latest.accepted, state="accepted").order_by("pk").first() if latest and latest.accepted else None
        evidence = [(obs.observed, "Marked retrieval" if check else f"{obs.action} · {obs.outcome}", "observation"),
                    (obs.ingested, "Manager recorded the observation", "manager")]
        if check:
            evidence.append((check.issued, f"Check issued by {check.actor}", "check"))
        if receipt:
            evidence.append((receipt.verified, f"Matching {destination_name(receipt)} receipt", "receipt"))
        nearby = related_observations(obs)
        deliveries = obs.delivery_set.order_by("destination")
        context.update(case_context(selected))
        context.update(related=nearest_activity(nearby, obs), related_count=nearby.count(), deliveries=deliveries,
                       evidence=sorted(evidence, key=lambda event: event[0]), info=info, latest=latest, check=check, receipt=receipt, receipt_name=destination_name(receipt) if receipt else "",
                       obs=obs, headline=headline(selected, bool(check), receipt), writable=writable, form=form, mode=mode,
                       acceptance=acceptance, back=queue_url(request, "Cases", str(selected.pk)),
                       updates=selected.caseupdate_set.order_by("pk"), hold_form=HoldForm(prefix="hold"),
                       hold=EvidenceHold.objects.filter(finding=selected, until__gt=timezone.now()).first())
    return page(request, "Cases", "workspace_cases.html", **context)
