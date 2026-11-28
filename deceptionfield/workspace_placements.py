from hashlib import sha256
from collections import Counter
from copy import deepcopy
from urllib.parse import urlencode
from datetime import timedelta

import yaml
from django import forms
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .editor import PlacementForm
from .models import PlacementCheck, Sensor
from .navigation import queue_url, remember, scope
from .operations import placement_rows
from .services import change, operations, parse_manifest, placement
from .views import allowed, page, paged, roles
from .workspace_cases import destination_name


class InventoryForm(forms.Form):
    location = forms.CharField(label="Where did you check?", max_length=120)
    source = forms.CharField(label="Inventory source or record", max_length=120)
    result = forms.ChoiceField(label="What did you find?", choices=[
        ("", "Choose a result"), ("present", "Present"), ("removed", "Removed"), ("unknown", "Source unavailable")])
    hours = forms.IntegerField(label="Valid for (hours)", initial=24, min_value=1, max_value=720)


def summarize(sensor, now):
    records = []
    latest_checks = {}
    for row in placement_rows(sensor, now):
        if not row["current"]:
            continue
        item = placement(sensor.desired, row["key"])
        check = row["check"]
        row["item"] = item
        row["anchor"] = f"{sensor.pk}-{row['key']}"
        if row["intended"] and not check:
            row["anchor"] += "-" + sha256(row["location"].encode()).hexdigest()[:16]
        if check:
            row["anchor"] += f"-{check.pk}"
        row["inventory_label"] = ("Unchecked" if not check else "Source unavailable" if row["inventory"] == "unknown"
                                  else row["inventory"].capitalize())
        row["delivery_name"] = destination_name(row["job"]) if row["job"] else "Destination"
        if check:
            latest_checks[row["key"]] = max(latest_checks.get(row["key"], 0), check.pk)
        records.append(row)
    for row in records:
        row["previous_check"] = latest_checks.get(row["key"], 0)
    return records


def edit_form(sensor, item, data):
    form = PlacementForm(data, initial=item)
    form.fields["id"].disabled = True
    manifest = sensor.desired.manifest
    for field, choices in (("listener", [v["id"] for v in manifest["listeners"]]), ("asset", manifest["assets"])):
        form.fields[field].choices = [(v, v) for v in choices]
    return form


@login_required
@require_http_methods(["GET", "POST"])
def placements(request, name=None, key=None):
    grants = roles(request.user)
    site = scope(request, grants)
    sensors = allowed(request).filter(retired=False, desired__isnull=False).order_by("site_id", "pk")
    if name:
        sensor = get_object_or_404(sensors, pk=name)
        if site and sensor.site_id != site:
            if "site" in request.GET:
                raise Http404
            site = sensor.site_id
    remember(request, "Placements", site)
    if site:
        sensors = sensors.filter(site_id=site)
    term = request.GET.get("q", "").strip()[:100]
    location = request.GET.get("location")
    status = request.GET.get("inventory", "")
    counts = Counter()
    now = timezone.now()
    records = []
    selected = None
    register = settings.CONFIG.get("intended_locations", {}).get(site, {})
    intended = {(sensor_id, key, location) for sensor_id, placements in register.items()
                for key, locations in placements.items() for location in locations}
    located = {}
    for sensor in sensors:
        for row in summarize(sensor, now):
            if row["intended"] and site:
                located[sensor.pk, row["key"], row["location"]] = row
            if (sensor.pk, row["key"]) == (name, key):
                if location == row["location"] or location is None and selected is None:
                    selected = row
            if not term or any(term.casefold() in str(value).casefold() for value in (
                    row["key"], row["item"]["title"], row["owner"], row["location"], sensor.pk, sensor.site_id)):
                counts[row["inventory_label"]] += 1
                if not status or status == row["inventory_label"]:
                    records.append(row)
    outstanding = []
    for sensor_id, key, location_name in sorted(intended):
        row = located.get((sensor_id, key, location_name))
        if not row or row["inventory"] != "present":
            outstanding.append(dict(sensor=sensor_id, key=key, location=location_name, row=row))
    rows = paged(request, records)
    if name and not selected:
        raise Http404
    selected = selected or next(iter(rows), None)
    ctx = dict(intended_total=len(intended), present_total=len(intended)-len(outstanding),
               outstanding=outstanding, coverage_counts=[(label, counts[label]) for label in ("Present","Removed","Source unavailable","Stale","Unchecked")],
               inventory=status, rows=rows, selected=selected, explicit=bool(name), term=term)
    if request.method == "POST" and not name:
        raise Http404
    if selected:
        sensor, item = selected["sensor"], selected["item"]
        key = item["id"]
        role = grants[sensor.site_id]
        writable = role in ("engineer", "operator")
        editable = writable and "plan" in operations(sensor)
        url = reverse("placement-detail", args=[sensor.pk, key]) + queue_url(request, "Placements").removeprefix("/placements/")
        def location_url(value):
            separator = "&" if "?" in url else "?"
            return url + separator + urlencode({"location": value})

        mode = request.POST.get("action", request.GET.get("mode", ""))
        form = None
        error = ""
        ticket = ""
        diff = []
        if mode in ("inventory", "edit", "apply") or request.method == "POST":
            if not writable or mode in ("edit", "apply") and not editable:
                raise PermissionDenied
            if mode == "inventory":
                form = InventoryForm(request.POST if request.method == "POST" else None, initial={"location": selected["location"]})
            elif mode == "edit":
                form = edit_form(sensor, item, request.POST if request.method == "POST" else None)
            elif mode not in ("apply", "acknowledge") or request.method != "POST":
                raise Http404
        if request.method == "POST":
            try:
                if request.POST.get("generation") != str(sensor.generation):
                    raise ValueError("This placement changed. Reopen it before saving.")
                if mode == "acknowledge":
                    with transaction.atomic():
                        locked = get_object_or_404(Sensor.objects.select_for_update(), pk=name, site_id=sensor.site_id, retired=False)
                        if locked.generation != sensor.generation:
                            raise ValueError("This revision changed. Reopen the placement before acknowledging it.")
                        check_id = request.POST.get("check", "")
                        if not check_id.isascii() or not check_id.isdigit() or len(check_id) > 18:
                            raise Http404
                        check = get_object_or_404(PlacementCheck.objects.select_for_update(), pk=int(check_id),
                                                  revision__sensor=locked, placement=key)
                        if not check.acknowledged:
                            check.acknowledged = now
                            check.acknowledged_by = request.user.get_username()
                            check.save(update_fields=("acknowledged", "acknowledged_by"))
                    return redirect(location_url(check.location))
                if mode == "inventory" and form.is_valid():
                    values = form.cleaned_data
                    with transaction.atomic():
                        locked = Sensor.objects.select_for_update().get(pk=sensor.pk)
                        if locked.generation != sensor.generation or locked.desired_id != sensor.desired_id or locked.retired:
                            raise ValueError("This revision changed. Reopen the placement before recording inventory.")
                        checks = PlacementCheck.objects.filter(revision__sensor=locked, placement=key)
                        if request.POST.get("previous") != str(checks.order_by("-pk").values_list("pk", flat=True).first() or 0):
                            raise ValueError("Another inventory record arrived. Reopen the placement before saving.")
                        PlacementCheck.objects.create(revision_id=locked.desired_id, placement=key, actor=request.user.get_username(),
                            expires=now+timedelta(hours=values["hours"]), **{k:values[k] for k in ("location","source","result")})
                    return redirect(location_url(values["location"]))
                if mode == "edit" and form.is_valid():
                    proposed = {**item, **form.cleaned_data}
                    draft = deepcopy(sensor.desired.manifest)
                    draft["placements"] = [proposed if p["id"] == key else p for p in draft["placements"]]
                    parse_manifest(yaml.safe_dump(draft))
                    diff = [(form.fields[k].label or k.capitalize(), item.get(k), v) for k,v in form.cleaned_data.items() if item.get(k) != v]
                    if diff:
                        ticket = signing.dumps([sensor.pk, key, sensor.generation, request.user.pk, role, form.cleaned_data],
                                               salt="placement-preview", compress=True)
                        mode = "preview"
                    else:
                        error = "No placement values changed."
                if mode == "apply":
                    subject, target, generation, actor, planned_role, values = signing.loads(
                        request.POST.get("ticket", ""), salt="placement-preview", max_age=600)
                    if (subject, target, actor, planned_role) != (sensor.pk, key, request.user.pk, role) or generation != sensor.generation:
                        raise ValueError("The preview is stale. Reopen this placement and preview again.")
                    draft = deepcopy(sensor.desired.manifest)
                    for entry in draft["placements"]:
                        if entry["id"] == key:
                            entry.update(values)
                    parse_manifest(yaml.safe_dump(draft))
                    change(sensor.pk, "apply", request.user.get_username(), draft, expected=generation)
                    return redirect(location_url(selected["location"]))
            except signing.BadSignature:
                error = "The preview expired or is invalid. Open the placement and preview again."
            except ValueError as exc:
                error = str(exc)[:400]
        ctx.update(form=form, mode=mode, ticket=ticket, diff=diff, error=error, detail_url=location_url(selected["location"]), previous_check=selected["previous_check"], writable=writable,
                   editable=editable, operator=role=="operator", actual=sensor.report.get("listeners",{}).get(item["listener"],{}).get("actual"),
                   checks=PlacementCheck.objects.filter(revision__sensor=sensor, placement=key).order_by("-pk"),
                   back=queue_url(request, "Placements", selected["anchor"]))
    from .microsoft_models import MicrosoftPlacement
    ctx["microsoft_sources"] = MicrosoftPlacement.objects.filter(
        revision__sensor__site_id__in=([site] if site in grants else grants)
    ).select_related("revision__sensor")[:100]
    return page(request, "Placements", "workspace_placements.html", **ctx)
