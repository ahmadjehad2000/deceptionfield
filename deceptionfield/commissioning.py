"""Match an operator-issued check to an ordinary, independently classified GET."""
from .readiness import listener_rows
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.cache import never_cache

from .targets import targets
from .models import Commission, Delivery, SearchRequest
from .services import digest, placement
from .views import allowed, page, roles


@login_required
@never_cache
def start(request, name):
    sensor = get_object_or_404(allowed(request), pk=name)
    if roles(request.user)[sensor.site_id] != "operator":
        raise PermissionDenied
    destinations = targets(sensor.site_id)
    now = timezone.now()
    manifest = sensor.desired.manifest if sensor.desired and not sensor.retired else {}
    web = {l["id"] for l in manifest.get("listeners", []) if l["protocol"] in ("http", "https")}
    choices = [p for p in manifest.get("placements", []) if p["audience"] == "restricted"
               and p["listener"] in web and not p.get("credential_digest")]
    recent = Commission.objects.filter(revision__sensor=sensor).order_by("-pk")
    capable = sensor.report.get("contract") in (3, 4, 5) and sensor.seen and sensor.seen <= now < sensor.seen + timedelta(seconds=30)
    if request.GET.get("placement"):
        choices = [p for p in choices if p["id"] == request.GET["placement"]]
    if request.method == "POST":
        item = next((p for p in choices if p["id"] == request.POST.get("placement")), None)
        dest = request.POST.get("destination")
        if not capable or not item or dest not in destinations:
            return HttpResponseBadRequest("Check the active placement, destination and sensor heartbeat.")
        token = secrets.token_hex(24)
        with transaction.atomic():
            # Serialize concurrent issuance and bound abandoned checks for this sensor.
            current = type(sensor).objects.select_for_update().get(pk=name)
            if current.retired or current.desired_id != sensor.desired_id:
                return HttpResponseBadRequest("The deployment changed. Refresh and select the placement again.")
            recent.filter(expires__lt=now - timedelta(days=30), evidence__isnull=True).delete()
            if recent.filter(expires__gt=now, evidence__isnull=True).count() >= 20:
                return HttpResponseBadRequest("Twenty checks are pending. Complete one or wait for expiry.")
            check = Commission.objects.create(revision=sensor.desired, placement=item["id"], destination=dest,
                                              digest=digest(token), actor=request.user.username, issued=now,
                                              expires=now + timedelta(minutes=10))
        return page(request, "Commission placement", "commission.html", sensor=sensor, check=check,
                    path=item["path"], tokenized=bool(item.get("token_digest")), marker=token)
    return page(request, "Commission placement", "commission.html", sensor=sensor, choices=choices,
                destinations=destinations, capable=capable, recent=recent[:10])


@login_required
@never_cache
def trace(request, name, pk):
    sensor = get_object_or_404(allowed(request), pk=name)
    check = get_object_or_404(Commission.objects.select_related("revision","evidence"), pk=pk, revision__sensor=sensor)
    item = placement(check.revision, check.placement)
    ready = sensor.desired_id == check.revision_id and any(
        row["listener"] == item["listener"] and row["status"] == "listening" for row in listener_rows(sensor))
    obs = check.evidence
    job = Delivery.objects.filter(evidence=obs, destination=check.destination).first() if obs else None
    from .receipts import searchable, request_search
    cfg = job.target.config if job and job.target_id else settings.CONFIG.get("destinations", {}).get(check.destination, {})
    kind = cfg.get("type")
    can_search = job and searchable(job, cfg)
    operator = roles(request.user)[sensor.site_id] == "operator"
    error = ""
    if request.method == "POST":
        if not operator:
            raise PermissionDenied
        if not can_search:
            return HttpResponseBadRequest("Search requires a completed handoff and a configured reader for this site.")
        request_search(job, request.user)
        return redirect("commission-trace", name=name, pk=pk)
    search = SearchRequest.objects.filter(delivery=job).order_by("-pk").first() if job else None
    return page(request, "Commission placement", "trace.html", sensor=sensor, check=check, item=item, ready=ready,
                obs=obs, job=job, kind=kind, can_search=can_search, operator=operator, search=search, expired=timezone.now() >= check.expires, error=error)
