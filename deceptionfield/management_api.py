"""Session-authenticated site-scoped v1 resources. Django CSRF middleware protects writes."""
import hashlib
import json
import re
from uuid import uuid4

from django.db import transaction
from django.http import JsonResponse
from pydantic import ValidationError
import yaml

from .models import ApiMutation, Membership, Observation, PackInstallation, Sensor
from .readiness import listener_rows
from .services import change, engineer_scope_ok, parse_manifest


def reply(payload, status=200, correlation=None, generation=None):
    result = JsonResponse(payload, status=status)
    result["Cache-Control"] = "private, no-store"
    result["X-Request-ID"] = str(correlation or uuid4())
    if generation is not None:
        result["ETag"] = f'"{generation}"'
    return result


def error(code, status, allow=None):
    result = reply({"error": {"code": code}}, status)
    if allow:
        result["Allow"] = allow
    return result


def resources(request):
    return Sensor.objects.select_related("desired").filter(site__membership__user=request.user)


def endpoint(request, methods):
    if not request.user.is_authenticated:
        return error("authentication_required", 401)
    if request.method not in methods:
        return error("method_not_allowed", 405, ", ".join(methods))


def listening(request, name):
    denied = endpoint(request, ("GET",))
    if denied is not None:
        return denied
    sensor = resources(request).filter(pk=name).first()
    if sensor is None:
        return error("not_found", 404)
    return reply({"version": 1, "site": sensor.site_id, "sensor": sensor.pk, "generation": sensor.generation,
                  "desired_revision": sensor.desired_id, "listeners": listener_rows(sensor)})


def sensors(request):
    denied = endpoint(request, ("GET",))
    if denied is not None:
        return denied
    text = request.GET.get("limit", "30")
    cursor = request.GET.get("after", "")
    if not re.fullmatch(r"[1-9][0-9]?", text) or len(cursor) > 63:
        return error("invalid_page", 400)
    limit = int(text)
    q = resources(request).filter(pk__gt=cursor).order_by("pk")
    rows = list(q.values("name", "site_id", "retired", "generation", "desired_id")[:limit+1])
    return reply({"version": 1, "items": rows[:limit], "next_after": rows[limit-1]["name"] if len(rows)>limit else None})


def deployment(request, name):
    denied = endpoint(request, ("GET", "PUT"))
    if denied is not None:
        return denied
    sensor = resources(request).filter(pk=name).first()
    if sensor is None:
        return error("not_found", 404)
    if request.method == "GET":
        return reply({"version": 1, "sensor": sensor.pk, "site": sensor.site_id, "generation": sensor.generation,
                      "manifest": sensor.desired.manifest if sensor.desired else None}, generation=sensor.generation)
    if request.content_type != "application/json":
        return error("expected_json", 415)
    match = re.fullmatch(r'"(0|[1-9][0-9]{0,9})"', request.headers.get("If-Match", ""))
    key = request.headers.get("Idempotency-Key", "")
    if not match:
        return error("generation_required", 428)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", key):
        return error("invalid_idempotency_key", 400)
    if len(request.body) > 128000:
        return error("manifest_too_large", 413)
    try:
        # This endpoint accepts JSON. Legacy CLI and UI YAML use the same canonical manifest parser.
        manifest = parse_manifest(yaml.safe_dump(json.loads(request.body)))
    except (ValueError, UnicodeError, ValidationError, RecursionError):
        return error("invalid_manifest", 400)
    if (manifest["sensor"], manifest["site"]) != (name, sensor.site_id):
        return error("scope_mismatch", 400)
    expected = int(match[1])
    fingerprint = hashlib.sha256(json.dumps([expected, manifest], sort_keys=True).encode()).hexdigest()
    with transaction.atomic():
        member = Membership.objects.select_for_update().filter(user=request.user, site=sensor.site).first()
        if member is None:
            return error("not_found", 404)
        sensor = Sensor.objects.select_for_update().get(pk=name)
        if member.role not in ("engineer", "operator") or member.role == "engineer" and (sensor.retired or not sensor.desired_id):
            return error("permission_denied", 403)
        if member.role == "engineer" and not engineer_scope_ok(sensor.desired.manifest, manifest):
            return error("permission_denied", 403)
        old = ApiMutation.objects.filter(sensor=sensor, actor=request.user, key=key).first()
        if old:
            if old.fingerprint != fingerprint:
                return error("idempotency_conflict", 409)
            return reply(old.result, correlation=old.correlation, generation=old.result["generation"])
        if expected != sensor.generation:
            return error("generation_changed", 412)
        try:
            updated = change(name, "apply", request.user.get_username(), manifest=manifest, expected=expected)
        except ValueError:
            return error("deployment_unavailable", 409)
        payload = {"version": 1, "sensor": name, "generation": updated.generation, "desired_revision": updated.desired_id}
        receipt = ApiMutation.objects.create(sensor=sensor, actor=request.user, key=key, fingerprint=fingerprint,
                                            correlation=uuid4(), result=payload)
        return reply(payload, correlation=receipt.correlation, generation=updated.generation)

def observation(request, name, event_id):
    denied = endpoint(request, ("GET",))
    if denied is not None:
        return denied
    obs = Observation.objects.filter(sensor__in=resources(request), sensor_id=name, event_id=event_id
        ).select_related("sensor", "revision", "envelope", "commission").first()
    if obs is None:
        return error("not_found", 404)
    stamp = getattr(obs, "envelope", None)
    exercise = getattr(obs, "commission", None)
    packs = list(PackInstallation.objects.filter(sensor_id=name, deployment_id=obs.revision_id)
                 .order_by("pk").values("name", "number", "digest")[:17])
    return reply({"api_version": 1, "event_version": 2 if stamp else 1, "event_id": obs.event_id,
                  "sensor": obs.sensor_id, "site": obs.sensor.site_id, "provenance": obs.provenance,
                  "boot_id": stamp.boot_id if stamp else None, "sequence": stamp.sequence if stamp else None,
                  "clock_quality_reported": stamp.clock_quality if stamp else "unknown",
                  "observed": obs.observed, "received": obs.ingested,
                  "observed_after_receipt": obs.observed > obs.ingested,
                  "deployment_revision": obs.revision_id, "deployment_digest": obs.revision.digest,
                  "signed_packs": packs[:16], "additional_packs": len(packs) > 16,
                  "placement": obs.placement or None, "session": obs.lineage,
                  "action": obs.action, "outcome": obs.outcome,
                  "transport_peer": None if obs.provenance == "microsoft-audit" else obs.peer,
                  **({"provider_record": obs.microsoftevidence.provider_id, "provider_reported_ip": obs.peer}
                     if obs.provenance == "microsoft-audit" else {}),
                  "peer_topology": obs.peer_topology, "independently_verified_origin": None,
                  "commission_id": exercise.pk if exercise else None,
                  "normalized_event_sha256": stamp.digest if stamp else None,
                  "evidence_path": f"/observations/{obs.pk}/"})

def commissioning_readiness(request, name, pk):
    from .models import Commission
    from .readiness import commissioning_stages

    denied = endpoint(request, ("GET",))
    if denied is not None:
        return denied
    check = Commission.objects.filter(pk=pk, revision__sensor_id=name,
        revision__sensor__in=resources(request)).select_related("revision__sensor__desired", "evidence").first()
    if check is None:
        return error("not_found", 404)
    return reply(commissioning_stages(check))
