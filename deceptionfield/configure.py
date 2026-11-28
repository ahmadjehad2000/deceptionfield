from .readiness import listener_rows
from datetime import timedelta
from functools import lru_cache
import json
from pathlib import Path

from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Count, Exists, Max, OuterRef, Q, Subquery
from django.http import Http404, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .contracts import CAPABILITIES
from .evidence_cli import COMMANDS
from .models import Delivery, Membership, NetworkLabelSet, Observation, Sensor, Site
from .network_labels import NetworkLabels
from .geography import dataset, ranges
from .navigation import remember, scope, scoped_url
from .targets import targets
from .views import page, roles


@lru_cache(maxsize=1)
def command_catalog():
    details = json.loads(Path(__file__).with_name("data").joinpath("evidence-inputs.json").read_text("utf-8"))
    return [(cmd, pair[0], details[pair[0]]) for cmd, pair in sorted(COMMANDS.items())]


class SiteForm(forms.Form):
    name = forms.RegexField(r"^[a-z][a-z0-9-]{0,49}$", max_length=50, label="Site ID",
                           help_text="Use lowercase letters, numbers and hyphens.")


@login_required
@require_http_methods(["GET","POST"])
def configure(request):
    grants = roles(request.user)
    site = scope(request, grants)
    remember(request, "Configure", site)
    form = SiteForm()
    action = request.POST.get("action")
    if request.method == "POST":
        if action == "create":
            if not request.user.has_perm("deceptionfield.add_site"):
                raise PermissionDenied
            form = SiteForm(request.POST)
            if form.is_valid():
                try:
                    with transaction.atomic():
                        new = Site.objects.create(name=form.cleaned_data["name"])
                        Membership.objects.create(user=request.user,site=new,role="operator")
                    return redirect(scoped_url("/configure/", new.pk))
                except IntegrityError:
                    form.add_error("name","This site ID is already in use.")
        elif action in ("enable","disable"):
            if not site or grants.get(site) != "operator":
                raise PermissionDenied
            with transaction.atomic():
                Site.objects.select_for_update().get(pk=site)
                obj = get_object_or_404(NetworkLabelSet,site_id=site,digest=request.POST.get("digest"))
                current = NetworkLabelSet.objects.filter(site_id=site,enabled=True)
                if (current.values_list("digest",flat=True).first() or "") != request.POST.get("previous"):
                    return HttpResponseBadRequest("The enabled network register changed. Reload the preview.")
                if action == "enable":
                    current.update(enabled=False)
                obj.enabled = action == "enable"
                obj.save(update_fields=["enabled"])
            return redirect(scoped_url("/configure/",site)+"#extensions")
        else:
            return HttpResponseBadRequest("Unknown configuration action.")
    sensors = []
    enabled_protocols, bound_protocols, faults, last_seen = set(), set(), set(), {}
    if site:
        receipt = Delivery.objects.filter(evidence__sensor_id=OuterRef("pk"), evidence__revision_id=OuterRef("desired_id"),
                                          verified__isnull=False)
        sent = Delivery.objects.filter(evidence__sensor_id=OuterRef("pk"), evidence__revision_id=OuterRef("desired_id"),
                                      state__in=("acknowledged","written"))
        for s in Sensor.objects.filter(site_id=site,retired=False).select_related("desired").annotate(
                verified_event=Subquery(receipt.order_by("-verified").values("evidence_id")[:1]),
                last_verified=Subquery(receipt.order_by("-verified").values("verified")[:1]), sent=Exists(sent)).order_by("name"):
            desired = s.desired.manifest.get("listeners",[]) if s.desired_id else []
            now = timezone.now()
            rows = listener_rows(s, now)
            fresh = bool(s.seen and now - timedelta(seconds=30) < s.seen <= now)
            bound = bool(desired and all(row["status"] == "listening" for row in rows))
            for row in rows:
                if not row["target"]:
                    continue
                protocol = row["target"]["protocol"]
                enabled_protocols.add(protocol)
                if row["status"] == "listening":
                    bound_protocols.add(protocol)
                    last_seen[protocol] = max(last_seen.get(protocol, s.seen), s.seen)
                elif row["status"] in ("failed", "degraded"):
                    faults.add(protocol)
            stage = ("Configure deployment" if not s.desired_id else "Verify listener readiness" if not bound else
                     "Exact receipt recorded" if s.verified_event else "Verify destination receipt" if s.sent else "Check first delivery")
            sensors.append(dict(sensor=s,stage=stage,bound=bound,fresh=fresh))
    extensions = NetworkLabelSet.objects.filter(site_id=site).order_by("-enabled","-pk") if site else NetworkLabelSet.objects.none()
    preview = get_object_or_404(extensions, digest=request.GET["preview"]) if "preview" in request.GET else None
    destinations = targets(site) if site else {}
    sample = []
    if preview:
        rules = NetworkLabels(preview.entries)
        peers = Observation.objects.filter(sensor__site_id=site).order_by("-observed").values_list("peer", flat=True)[:100]
        for peer in dict.fromkeys(peers):
            sample.append((peer,rules.match(peer)))
            if len(sample) == 5:
                break
    inventory = Site.objects.filter(pk__in=grants).annotate(sensor_count=Count("sensor",filter=Q(sensor__retired=False))).order_by("pk")
    confirmed = Delivery.objects.filter(evidence__sensor__site_id__in=grants,verified__isnull=False).values(
        "evidence__sensor__site_id").annotate(last=Max("verified"))
    last_receipts = {r["evidence__sensor__site_id"]:r["last"] for r in confirmed}
    directory,date = dataset()
    return page(request,"Configure","configure.html",site_form=form,can_create=request.user.has_perm("deceptionfield.add_site"),
                operator=grants.get(site)=="operator", engineer=grants.get(site)=="engineer", sensors=sensors,
                sites=sorted(grants),dest_names=sorted(destinations),catalog=[(p,actions,last_seen.get(p)) for p,actions in CAPABILITIES.items()], faults=faults,
                setup_inventory=[(s,last_receipts.get(s.pk)) for s in inventory],sample=sample,
                geo_ready=all(ranges(directory,v) is not None for v in (4,6)), geo_date=date,
                commands=command_catalog(),
                enabled_protocols=enabled_protocols, bound_protocols=bound_protocols, extensions=extensions.defer("entries"),preview=preview,
                active_digest=extensions.filter(enabled=True).values_list("digest",flat=True).first() or "")
