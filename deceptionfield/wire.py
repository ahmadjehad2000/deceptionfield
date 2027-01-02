import base64
from datetime import timedelta
import binascii
import logging
import re

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from ipaddress import IPv4Address, IPv6Address

from pydantic import AwareDatetime, Field, ValidationError, model_validator
from typing import Annotated, ClassVar, Literal
from uuid import UUID
from .contracts import (HOST_PROTOCOLS, PRIVILEGED_PORT, IDENTITIES, IDENTITY_OS, LISTENERS_MAX, REACH, PROFILE_ACCOUNTS, PROFILE_EDIT, PROFILE_REGISTRY, REGISTRY_EDITS,
                        SERVICE_PROTOCOLS, TARPIT, Batch, Contract, Name, RuntimeProfile, Short)
from . import agentupdate, capture, config, deploykit, enrollment, persona, reach, runs, trails, uploads
from . import packets as pcap
from .models import Sensor, RuntimeRevision
from .canaryhttp import client_address
from .services import digest, ingest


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


class AgentInfo(Contract):
    version: Short
    os: Literal["windows", "linux", "darwin"]
    arch: Literal["amd64", "arm64"]
    mode: Literal["network", "endpoint"]
    capabilities: list[Name] = Field(max_length=96)


class _Stated(Contract):
    """One state of an explicit union: `reason` is given exactly when the state is the failing one."""
    reason: str = Field(default="", max_length=120)

    @model_validator(mode="after")
    def reason_with_failure(self):
        if (self.state == self.FAILING) != bool(self.reason):
            raise ValueError(f"a reason is given exactly when the state is {self.FAILING}")
        return self


class FileState(_Stated):
    """A placed decoy file: absent | present | drifted | restoring | failed{reason}."""
    FAILING: ClassVar[str] = "failed"
    state: Literal["absent", "present", "drifted", "restoring", "failed"]


class WatchState(_Stated):
    """The access watcher: off | starting | watching | unavailable{reason}."""
    FAILING: ClassVar[str] = "unavailable"
    state: Literal["off", "starting", "watching", "unavailable"]


class CaptureHealth(Contract):
    """The packet capture's state on an agent (docs/packet-capture.md)."""
    backend: Literal["af_packet", "bpf", "npcap", "pktmon", "none"]
    available: bool
    enabled: bool
    state: Literal["off", "capturing", "failed", "unavailable"]
    packets: int = Field(ge=0)
    dropped: int = Field(ge=0)
    ring_bytes: int = Field(ge=0)
    last_error: str = Field(default="", max_length=200)


class Health(Contract):
    """How an agent itself is doing (health.agent_problems): sent only once the sync answer said `health`."""
    uptime_s: int = Field(ge=0)
    memory_bytes: int = Field(ge=0)
    goroutines: int = Field(ge=0)
    disk_free_bytes: int | None = Field(ge=0)
    clock: AwareDatetime
    addresses: list[IPv4Address | IPv6Address] = Field(max_length=16)
    capture: CaptureHealth | None = None


class UpdateStatus(Contract):
    """How an agent's last automatic update ended (agentupdate.py): sent only once the sync answer said `updates`."""
    state: Literal["updated", "rolled-back", "failed"]
    from_version: Short
    to_version: Short
    reason: str = Field(default="", max_length=200)
    at: AwareDatetime


class ServiceLimits(Contract):
    """How an agent's Linux service is confined (docs/agent.md): `limited` to what its decoys need, or root without
    limits; and whether it may edit users' `profiles`. Sent only once the sync answer said `service`."""
    limited: bool
    profiles: bool


class Apart(Contract):
    """Whether an agent's network decoys run in a process of their own without rights on the host, or why not. Sent only
    once the sync answer said `apart`."""
    on: bool
    reason: str = Field(default="", max_length=200)


class Limits(Contract):
    """What a machine's owner does not let this manager ask of its agent (`limits` in its agent.json), and why the
    process of its decoys could open connections of its own: empty when it cannot. Sent only once the sync answer said
    `limits`. Nothing here can change them."""
    ports: list[Annotated[str, Field(pattern=r"^[0-9]{1,5}(-[0-9]{1,5})?$")]] | None = Field(default=None, max_length=100)
    packet_capture: bool = True
    passwords: bool = True
    web_content: bool = True
    hit_log: Literal["", "system", "syslog"] = ""  # Where the machine writes each hit as well.
    connects: str = Field(default="", max_length=200)


class CaptureUpload(Contract):
    """One packet slice an agent captured around an event (packets.receive)."""
    event: UUID
    backend: str = Field(max_length=16)
    packets: int = Field(ge=1, le=pcap.PACKETS_MAX)
    data: str = Field(max_length=4 * pcap.GZIP_MAX // 3 + 4)  # The gzip, base64.


class FileUpload(Contract):
    """One part of a file written to the SMB decoy (uploads.receive)."""
    event: UUID
    share: str = Field(max_length=80)
    name: str = Field(min_length=1, max_length=200)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0, le=uploads.UPLOAD_MAX)
    index: int = Field(ge=0, lt=uploads.PARTS_MAX)
    parts: int = Field(ge=1, le=uploads.PARTS_MAX)
    data: str = Field(max_length=4 * (uploads.PART_MAX + 4096) // 3 + 4)  # The part's gzip, base64.


class Enrol(Contract):
    token: str = Field(max_length=200)
    hostname: str = Field(max_length=255)
    agent: AgentInfo


class IdentityState(Contract):
    """Who one server of an agent says it is: an identity of the manifest (`id`), or an address (`address`)."""
    id: str = Field(max_length=63)
    address: str = Field(max_length=45)
    os: str = Field(max_length=120)
    domain: str = Field(max_length=15)
    host: str = Field(max_length=15)
    linux_host: str = Field(max_length=63)


class ReachFound(Contract):
    n: int = Field(ge=1)
    outcome: Literal[reach.OUTCOMES]


class ReachReport(Contract):
    """How the connections a sync answer's `reach` asked for went; sent only when it asked."""
    id: int = Field(ge=1)
    results: list[ReachFound] = Field(max_length=reach.TARGETS_MAX)


class Report(Contract):
    agent: AgentInfo | None = None
    runtime: RuntimeStatus | None = None
    contract: Literal[1,2,3,4] = 1
    receipt_fault: bool = False
    oldest_pending: AwareDatetime | None = None
    backlog: int = Field(ge=0)
    stored: AwareDatetime | None
    ack: AwareDatetime | None
    loss: Loss | None
    gaps: list[Loss] = Field(default_factory=list,max_length=16)
    listeners: dict[Name, State] = Field(max_length=LISTENERS_MAX)
    reached: dict[Name, AwareDatetime] = Field(max_length=LISTENERS_MAX)
    renderer: Literal["disabled","rendered","fallback"] = "disabled"
    files: dict[Name, FileState] = Field(default_factory=dict, max_length=320)
    watch: WatchState | None = None
    health: Health | None = None
    update: UpdateStatus | None = None
    # Who the manifest's identities, and with `per_address` the host's addresses, say they are.
    identities: list[IdentityState] | None = Field(default=None, max_length=64)
    reach: ReachReport | None = None
    apart: Apart | None = None
    limits: Limits | None = None
    service: ServiceLimits | None = None  # How the agent's Linux service is confined; sent once the answer said so.
    # What the decoys drew from the persona seed (persona.py), for the console.
    persona: dict[Annotated[str, Field(pattern=r"^[a-z_]{1,16}$")], Annotated[str, Field(max_length=120)]] | None = Field(
        default=None, max_length=12)

    @property
    def file_decoy(self):
        return bool(self.agent) and deploykit.FILE_DECOY in self.agent.capabilities


def without_files(manifest):
    """The manifest without file listeners, their placements, exceptions and assets: for sensors and agents
    without `file-decoy`, which would refuse them."""
    files = {row["id"] for row in manifest["listeners"] if row["protocol"] == "file"}
    if not files:
        return manifest
    placements = [row for row in manifest["placements"] if row["listener"] not in files]
    kept = {row["id"] for row in placements}
    used = {asset for row in placements for asset in (row["asset"], row.get("repeat_asset")) if asset}
    removed = {row["asset"] for row in manifest["placements"] if row["listener"] in files} - used
    return {**manifest, "listeners": [row for row in manifest["listeners"] if row["id"] not in files],
            "placements": placements,
            "exceptions": [row for row in manifest.get("exceptions", []) if row["placement"] in kept],
            "assets": {key: value for key, value in manifest["assets"].items() if key not in removed}}


# A protocol decoy is served by an agent that says so; this one says it can bind a port below 1024.
PRIVILEGED_PORTS = "privileged-ports"
# How far an event's time may stray from the manager's clock (WIRE-040/041). A clock ahead would hold an incident's
# last-seen time in the future; one decades behind is a reset clock. An agent drops an event refused alone three
# times and counts it as lost, so one bad clock reading never blocks its spool.
CLOCK_AHEAD = timedelta(minutes=10)
CLOCK_BEHIND = timedelta(days=90)


class OutsideClock(ValueError):
    pass


logger = logging.getLogger(__name__)
GENERIC_REFUSAL = "Batch or status outside contract or quota"


def refusal(error: ValueError) -> str:
    """What a 422 says (WIRE-042): the first contract error's place in the body and pydantic's message, never the
    value it was given; else the refusal's own text. At most 200 characters."""
    if isinstance(error, ValidationError):
        first = error.errors(include_input=False, include_url=False, include_context=False)[0]
        # Field names and indexes only: a union's branch shows as pydantic's own schema text, which says nothing.
        where = ".".join(str(part) for part in first["loc"]
                         if isinstance(part, int) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", part))
        return (f"{where}: {first['msg']}" if where else first["msg"])[:200]
    return (str(error) or GENERIC_REFUSAL)[:200]


def _in_clock(events, now):
    for event in events:
        if event.observed > now + CLOCK_AHEAD:
            raise OutsideClock("An event is dated more than 10 minutes ahead of the manager's clock: "
                               "check the sensor's clock")
        if event.observed < now - CLOCK_BEHIND:
            raise OutsideClock("An event is dated more than 90 days ago: check the sensor's clock")
    return events


DECOY_HOST_V6 = "decoy-host-v6"


class ReplyRequest(Contract):
    """A decoy's request for a reply from the self-hosted model (replies.py)."""
    surface: Literal["shell", "http", "pop3", "ai-api"]
    session: Annotated[str, Field(pattern=r"^[0-9a-f-]{8,64}$")]
    input: Annotated[str, Field(max_length=2048)]
    persona: dict[Annotated[str, Field(pattern=r"^[a-z_]{1,32}$")], Annotated[str, Field(max_length=200)]] = Field(
        default_factory=dict, max_length=8)


def _replies_on(sensor):
    from . import replies
    return sensor.capture_level == "research" and replies.active(sensor.site.client)


def as_one_server(manifest):
    """The manifest for an agent or sensor that is one server only. A listener for some addresses is left out: such an
    agent would serve it on every one."""
    if not any(manifest.get(key) for key in ("identities", "per_address")) \
            and not any(row.get("listen_on") for row in manifest["listeners"]):
        return manifest
    out = {key: value for key, value in manifest.items() if key not in ("identities", "per_address")}
    kept = [row for row in manifest["listeners"] if not row.get("listen_on")]
    ids = {row["id"] for row in kept}
    placements = [row for row in manifest["placements"] if row["listener"] in ids]
    names = {row["id"] for row in placements}
    return {**out, "listeners": kept, "placements": placements,
            "exceptions": [row for row in manifest.get("exceptions", []) if row["placement"] in names]}


def for_capabilities(manifest, capabilities):
    """The manifest without the protocol decoys an agent does not say it serves, and without the listeners below
    port 1024 it does not say it can bind: an older agent is never sent what it would refuse. A decoy-host or
    poison-watch listener goes only to an agent that names it too. HTTP and TCP listeners are left to the agent to
    refuse, as before; an SSH one never gets here for an agent that does not serve it (`compatible`)."""
    def served(row):
        if row["protocol"] in ("https", *SERVICE_PROTOCOLS, *HOST_PROTOCOLS) and row["protocol"] not in capabilities:
            return False
        port = row.get("port")
        return port is None or port >= PRIVILEGED_PORT or PRIVILEGED_PORTS in capabilities
    def v4_only(row):
        """An agent that does not claim IPv6 decoy hosts is sent only the IPv4 ones."""
        if row["protocol"] != "decoy-host" or DECOY_HOST_V6 in capabilities:
            return row
        addresses = [a for a in row["addresses"] if ":" not in a]
        return {**row, "addresses": addresses} if addresses else None
    def placed(row):
        """A profile edit goes only to an agent that makes it."""
        if row.get("file_location") != "profile":
            return True
        # An agent that cannot tell accounts apart would edit everyone's profile: it is not sent such an edit at all.
        return PROFILE_EDIT in capabilities and (not row.get("accounts") or PROFILE_ACCOUNTS in capabilities) and (
            row.get("edit") not in REGISTRY_EDITS or PROFILE_REGISTRY in capabilities)
    def held(row):
        """A tarpit goes only to an agent that holds one; any other serves the listener as usual."""
        return row if TARPIT in capabilities or not row.get("tarpit") else {k: v for k, v in row.items() if k != "tarpit"}
    if IDENTITIES not in capabilities:
        manifest = as_one_server(manifest)
    elif IDENTITY_OS not in capabilities and any(row.get("os") for row in manifest.get("identities", [])):
        manifest = {**manifest, "identities": [{k: v for k, v in row.items() if k != "os"} for row in manifest["identities"]]}
    kept = [v4_only(held(row)) for row in manifest["listeners"] if served(row)]
    kept = [row for row in kept if row is not None]
    if kept == manifest["listeners"] and all(placed(row) for row in manifest["placements"]):
        return manifest
    ids = {row["id"] for row in kept}
    placements = [row for row in manifest["placements"] if row["listener"] in ids and placed(row)]
    names = {row["id"] for row in placements}
    return {**manifest, "listeners": kept, "placements": placements,
            "exceptions": [row for row in manifest.get("exceptions", []) if row["placement"] in names]}


@csrf_exempt
@require_POST
def wire(request, operation):
    if operation == "enroll":
        # Unauthenticated: the one-time token is the credential. The body carries it, so it is never logged.
        try:
            body = Enrol.model_validate_json(request.body)
        except ValueError:
            return JsonResponse({"error": "Enrolment outside contract"}, status=422)
        try:
            sensor, credential = enrollment.redeem(body.token, body.hostname, body.agent.model_dump(mode="json"))
        except enrollment.Rejected:
            return JsonResponse({"error": "Enrolment token rejected"}, status=403)
        except ValueError:
            # The sensor's plan is outside the contract; the token claim rolled back with it.
            return JsonResponse({"error": "Enrolment outside contract"}, status=422)
        return JsonResponse({"credential": credential, "sensor": sensor.name, "site": sensor.site_id}, status=201)
    header = request.headers.get("Authorization","")
    # Sensors of an archived client are refused exactly like a revoked credential.
    sensor = Sensor.objects.filter(credential=digest(header[7:]), site__client__archived=False).first() \
        if header.startswith("Bearer ") else None
    if not sensor:
        return JsonResponse({"error":"Sensor credential rejected"},status=403)
    runs.note(sensor, request.headers.get("DF-Run", ""), client_address(request), timezone.now())
    try:
        if operation == "captures":
            return _capture(sensor, CaptureUpload.model_validate_json(request.body))
        if operation == "uploads":
            return _upload(sensor, FileUpload.model_validate_json(request.body))
        if operation == "replies":
            from . import replies
            return JsonResponse({"text": replies.answer(sensor, ReplyRequest.model_validate_json(request.body))})
        if operation == "events":
            events = _in_clock(Batch.model_validate_json(request.body).events, timezone.now())
            return JsonResponse({"accepted": ingest(sensor, events)})
        if operation == "sync":
            report = Report.model_validate_json(request.body)
            Sensor.objects.filter(pk=sensor.pk).update(report=report.model_dump(mode="json", exclude={"reach"}), seen=timezone.now(),
                                                             left=timezone.now() if request.headers.get("DF-Leaving") == "1" else None)
            if report.reach:
                reach.take(sensor, report.reach, timezone.now())
            # A sensor whose endpoint items were placed once (or that serves nothing) skips this on the row it has.
            # Until then each file-decoy sync reads the client's plan, under no lock while there is nothing to add.
            if report.file_decoy and deploykit.endpoint_pending(sensor):
                sensor = deploykit.place_endpoint_items(sensor.pk)
            revision=sensor.desired
            manifest=revision.manifest if revision and not sensor.retired else None
            if manifest and report.contract==1:
                # An agent serves SSH from 0.2.4 on, and says so.
                ssh = report.agent is not None and "ssh" in report.agent.capabilities
                def compatible(m):
                    return (ssh or all(l["protocol"]!="ssh" for l in m["listeners"])) and not any(
                        p.get("repeat_asset") or p.get("render") for p in m["placements"])
                if not compatible(manifest):
                    # Keep the actual compatible revision while the sensor awaits an upgrade.
                    ids={s.actual for s in report.listeners.values() if s.actual}
                    revision=next((r for r in sensor.revision_set.filter(pk__in=ids).order_by("-pk") if compatible(r.manifest)),None)
                    manifest=revision.manifest if revision else None
                if manifest:
                    manifest={**manifest,"placements":[{k:v for k,v in p.items() if k not in ("repeat_asset","render")}
                                                       for p in manifest["placements"]]}
            if manifest and not report.file_decoy:
                manifest = without_files(manifest)
            if manifest and report.agent:
                manifest = for_capabilities(manifest, set(report.agent.capabilities))
            elif manifest:
                manifest = as_one_server(manifest)
                # The Docker sensor serves tcp and http itself and holds no tarpit.
                manifest = {**manifest, "listeners": [{k: v for k, v in row.items() if k != "tarpit"}
                                                      for row in manifest["listeners"]]}
            if manifest:
                # Topology is manager classification metadata, independent of adapter behavior.
                manifest = {**manifest, "placements": [{k:v for k,v in row.items() if k != "distribution"}
                                                       for row in manifest["placements"]],
                            "listeners": [{k:v for k,v in row.items() if k != "peer_topology"}
                                                      for row in manifest["listeners"]]}
            profile = RuntimeRevision.objects.filter(sensor=sensor).order_by("-pk").first() if report.runtime else None
            runtime = {"id": profile.pk, "profile": profile.profile} if profile else None
            return JsonResponse({"runtime_supported": True, "runtime": runtime, "manifest":manifest, "commissioning": True, "session_lineage": True,
                                 "detail": capture.VERSION,  # The newest contracts.Detail an event may carry.
                                 "health": True,  # The report may carry Health.
                                 "updates": True,  # The report may carry UpdateStatus.
                                 "apart": True,  # The report may carry Apart.
                                 "limits": True,  # The report may carry Limits.
                                 "service": True,  # The report may carry ServiceLimits.
                                 "identities": True,  # The report may carry IdentityState.
                                 "uploads": True,  # Files written to the SMB decoy go to /wire/uploads/.
                                 "signs": True,  # A web hit may say how the client greeted in TLS, and how many pages it stands for.
                                 "persona": persona.seed_for(sensor),  # Who its decoys say they are.
                                 # The client's other decoys to try, while a check runs (reach.py).
                                 **({"reach": asked} if report.agent and REACH in report.agent.capabilities
                                    and (asked := reach.ask(sensor, timezone.now())) else {}),
                                 # What leads from its decoys to others, and what opens them (trails.py).
                                 **({"trail": told} if report.agent and trails.CAPABILITY in report.agent.capabilities and not sensor.retired
                                    and (told := trails.answer(sensor, request.headers.get("DF-Trail", ""))) else {}),
                                 # Decoys may ask the self-hosted model for replies (replies.py).
                                 **({"replies": True} if _replies_on(sensor) else {}),
                                 # A newer bundled agent for this OS and architecture (agentupdate.py).
                                 **({"agent_update": up} if (up := agentupdate.offer(sensor, report)) else {}),
                                 "capture": sensor.capture_level,  # What its protocol decoys keep (settings).
                                 # A research session's terminal frames are taken (docs/session-replay.md).
                                 **({"replay": True} if config.value("research.replay") else {}),
                                 # Opt-in packet capture (packets.py): sent only while on.
                                 **({"packet_capture": own} if (own := pcap.settings_of(sensor)) else {}),
                                 "revision":revision.pk if revision else None,"generation":sensor.generation,
                                 "reset_epoch":sensor.change_set.filter(operation="reset").count()})
    except ValueError as error:
        reason = refusal(error)
        # A warning, so a sensor sending what the manager refuses shows in Diagnostics' recent errors.
        logger.warning("Refused %s from sensor %s: %s", operation, sensor.name, reason)
        return JsonResponse({"error": reason}, status=422)
    return JsonResponse({"error":"Unknown operation"},status=404)



def _upload(sensor, part):
    """Keep one part of a file written to the SMB decoy: 201 once the file is whole (200 while partial or when it
    was kept already), 404 while its event is not ingested (the agent tries again), 409 without research capture,
    429 past the sensor's files for today, 422 for anything else wrong."""
    try:
        state = uploads.receive(sensor, part.event, printable(part.share), printable(part.name), part.sha256,
                                part.size, part.index, part.parts, base64.b64decode(part.data, validate=True))
    except uploads.Off:
        return JsonResponse({"error": "Research capture is off for this sensor"}, status=409)
    except uploads.Missing:
        return JsonResponse({"error": "No event with this id yet"}, status=404)
    except uploads.OverQuota:
        return JsonResponse({"error": "Over today's files for this sensor"}, status=429)
    except (ValueError, binascii.Error) as error:
        return JsonResponse({"error": str(error)[:200] or "File outside contract"}, status=422)
    return JsonResponse({"stored": state != "partial", "state": state}, status=201 if state == "stored" else 200)


def printable(text):
    return "".join(c if c.isprintable() else "." for c in text)


def _capture(sensor, upload):
    """Keep a packet slice: 201 (200 when already kept), 404 while its event is not ingested (the agent tries
    again), 409 while packet capture is off, 429 past the sensor's daily_mb, 422 for anything else wrong."""
    try:
        data = base64.b64decode(upload.data, validate=True)
        held = pcap.PacketCapture.objects.filter(observation__sensor=sensor,
                                                    observation__event_id=upload.event).exists()
        pcap.receive(sensor, upload.event, upload.backend, upload.packets, data)
    except pcap.Off:
        return JsonResponse({"error": "Packet capture is off for this sensor"}, status=409)
    except pcap.Missing:
        return JsonResponse({"error": "No event with this id yet"}, status=404)
    except pcap.OverQuota:
        return JsonResponse({"error": "Over today's packet capture quota"}, status=429)
    except (ValueError, binascii.Error) as error:
        return JsonResponse({"error": str(error)[:200] or "Capture outside contract"}, status=422)
    return JsonResponse({"stored": True}, status=200 if held else 201)
