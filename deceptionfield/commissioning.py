"""Match an operator-issued check to an ordinary, independently classified GET."""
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
from .views import allowed, page, role_of


@login_required
@never_cache
def start(request, name):
    sensor = get_object_or_404(allowed(request), pk=name)
    if role_of(request,sensor.site_id) != "operator":
        raise PermissionDenied
    destinations = targets(sensor.site_id)
    now = timezone.now()
    # Commissioning is an HTTP round trip, so only routed placements, never decoy files.
    choices = [p for p in sensor.desired.manifest["placements"] if p["audience"] == "restricted" and p.get("path")] \
        if sensor.desired and not sensor.retired else []
    recent = Commission.objects.filter(revision__sensor=sensor).order_by("-pk")
    capable = sensor.report.get("contract") == 3 and sensor.seen and now - sensor.seen < timedelta(seconds=30)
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
    state = sensor.report.get("listeners", {}).get(item["listener"], {})
    ready = (sensor.seen and timezone.now() - sensor.seen < timedelta(seconds=30) and
             state.get("ready") and state.get("actual") == check.revision_id)
    obs = check.evidence
    job = Delivery.objects.filter(kind="record", evidence=obs, destination=check.destination).first() if obs else None
    kind = job.target.config["type"] if job and job.target_id else settings.CONFIG.get("destinations", {}).get(check.destination, {}).get("type")
    operator = role_of(request,sensor.site_id) == "operator"
    error = ""
    if request.method == "POST":
        if not operator:
            raise PermissionDenied
        if not job or kind != "elastic" or job.state != "acknowledged":
            return HttpResponseBadRequest("Search requires an acknowledged Elasticsearch record.")
        with transaction.atomic():
            Delivery.objects.select_for_update().get(pk=job.pk)
            SearchRequest.objects.get_or_create(delivery=job, completed__isnull=True, defaults={"actor":request.user.username})
        return redirect("commission-trace", name=name, pk=pk)
    search = SearchRequest.objects.filter(delivery=job).order_by("-pk").first() if job else None
    return page(request, "Commission placement", "trace.html", sensor=sensor, check=check, item=item, ready=ready,
                obs=obs, job=job, kind=kind, operator=operator, search=search, expired=timezone.now() >= check.expires, error=error)
