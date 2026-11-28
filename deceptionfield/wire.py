from django.http import JsonResponse
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from pydantic import AwareDatetime, Field
from typing import Literal
from .contracts import Batch, Contract, Name, RuntimeProfile
from .models import Sensor, RuntimeRevision
from .services import EventConflict, digest, ingest


class Bootstrap(Contract):
    credential_digest: str = Field(pattern=r"^[a-f0-9]{64}$")


class State(Contract):
    ready: bool
    actual: int | None
    port: int | None
    reason: str = Field(default="", max_length=80)


class Loss(Contract):
    count: int = Field(ge=1)
    first: AwareDatetime
    last: AwareDatetime


class RuntimeStatus(Contract):
    applied: int = Field(ge=0)
    reason: str = Field(max_length=120)
    collector_count: int = Field(ge=1, le=32)
    effective: RuntimeProfile


class Report(Contract):
    runtime: RuntimeStatus | None = None
    contract: Literal[1,2,3,4,5] = 1
    receipt_fault: bool = False
    oldest_pending: AwareDatetime | None = None
    backlog: int = Field(ge=0)
    stored: AwareDatetime | None
    ack: AwareDatetime | None
    loss: Loss | None
    gaps: list[Loss] = Field(default_factory=list,max_length=16)
    listeners: dict[Name, State] = Field(max_length=32)
    reached: dict[Name, AwareDatetime] = Field(max_length=32)
    renderer: Literal["disabled","rendered","fallback"] = "disabled"


@csrf_exempt
@require_POST
def wire(request, operation):
    header = request.headers.get("Authorization","")
    if operation == "bootstrap":
        if not header.startswith("Bearer dfboot_") or len(header) != 78:
            return JsonResponse({"error": "Bootstrap rejected"}, status=403)
        try:
            target = Bootstrap.model_validate_json(request.body).credential_digest
            with transaction.atomic():
                changed = Sensor.objects.filter(bootstrap_hash=digest(header[7:]), retired=False,
                    bootstrap_expires__gt=timezone.now()).update(credential=target, bootstrap_hash=None, bootstrap_expires=None)
        except (ValueError, IntegrityError):
            changed = False
        if not changed:
            return JsonResponse({"error": "Bootstrap rejected"}, status=403)
        return JsonResponse({"enrolled": True})
    sensor = Sensor.objects.filter(credential=digest(header[7:])).first() if header.startswith("Bearer ") else None
    if not sensor:
        return JsonResponse({"error":"Sensor credential rejected"},status=403)
    try:
        if operation == "identity":
            return JsonResponse({"sensor": sensor.pk})
        if operation == "events":
            return JsonResponse({"accepted":ingest(sensor,Batch.model_validate_json(request.body).events)})
        if operation == "sync":
            report = Report.model_validate_json(request.body)
            if not Sensor.objects.filter(pk=sensor.pk, credential=sensor.credential).update(
                    report=report.model_dump(mode="json"), seen=timezone.now()):
                return JsonResponse({"error":"Sensor credential rejected"}, status=403)
            revision=sensor.desired
            manifest=revision.manifest if revision and not sensor.retired else None
            if manifest and report.contract < 5 and any(l["protocol"] in ("smb", "ssh-shell") for l in manifest["listeners"]):
                manifest = revision = None
            if manifest and report.contract < 4 and any(p.get("credential_digest") for p in manifest["placements"]):
                # A legacy engine must never serve the protected asset without checking the credential.
                manifest = revision = None
            if manifest and report.contract==1:
                def compatible(m):
                    return all(l["protocol"]!="ssh" for l in m["listeners"]) and not any(
                        p.get("repeat_asset") or p.get("render") for p in m["placements"])
                if not compatible(manifest):
                    # Keep the actual compatible revision while the sensor awaits an upgrade.
                    ids={s.actual for s in report.listeners.values() if s.actual}
                    revision=next((r for r in sensor.revision_set.filter(pk__in=ids).order_by("-pk") if compatible(r.manifest)),None)
                    manifest=revision.manifest if revision else None
                if manifest:
                    manifest={**manifest,"placements":[{k:v for k,v in p.items() if k not in ("repeat_asset","render")}
                                                       for p in manifest["placements"]]}
            if manifest:
                # Topology is manager classification metadata, independent of adapter behavior.
                manifest = {**manifest, "placements": [{k:v for k,v in row.items() if k != "distribution"}
                                                       for row in manifest["placements"]],
                            "listeners": [{k:v for k,v in row.items() if k != "peer_topology"}
                                                      for row in manifest["listeners"]]}
            profile = RuntimeRevision.objects.filter(sensor=sensor).order_by("-pk").first() if report.runtime else None
            runtime = {"id": profile.pk, "profile": profile.profile} if profile else None
            return JsonResponse({"wire_contract": 5, "event_versions": [1, 2], "runtime_supported": True, "runtime": runtime, "manifest":manifest, "commissioning": True, "session_lineage": True,
                                 "revision":revision.pk if revision else None,"generation":sensor.generation,
                                 "reset_epoch":sensor.change_set.filter(operation="reset").count()})
    except PermissionError:
        return JsonResponse({"error":"Sensor credential rejected"}, status=403)
    except EventConflict:
        return JsonResponse({"error": "Event ID reused with conflicting observation data"}, status=409)
    except ValueError:
        return JsonResponse({"error":"Batch or status outside contract or quota"},status=422)
    return JsonResponse({"error":"Unknown operation"},status=404)

