"""Pull-only exports of what the decoys saw (docs/feeds.md): firewall blocklists, a MISP feed, Suricata rules and
Prometheus metrics. Nothing is pushed: a firewall, a MISP instance, Suricata's rule updater or Prometheus pulls them
with a feed token (ApiToken.scope "feeds"), which reads these and nothing else.

Every export lists only what is safe to block or share:
- network sources (an incident's peer), never a host and user;
- public addresses only: never private, loopback, link-local, CGNAT, documentation or other reserved ranges;
- never the manager's own addresses (the allowed hosts and trusted proxies) or an address in `feeds.never`;
- never an address its client expects (an active ExpectedSource), nor an incident resolved as benign, expected or a
  false positive.
No export names a client, a site, a user or a host: a MISP event or a rule says what was done, not to whom.
"""
import csv
import hashlib
import io
import json
import uuid
from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import ip_address, ip_network

from django.db.models import Count, Q
from django.utils import timezone

from . import config
from .models import ExpectedSource, Finding, Incident, Observation
from .rules import SEVERITIES, lookup

NOT_LISTED = ("benign", "expected", "false-positive")  # Resolutions that say the source is no threat.
NAMESPACE = uuid.UUID("5d6f8a2e-4c1b-4f0e-9a3d-7b2c1e0f9d84")  # MISP event and attribute uuids.
FORMATS = ("txt", "csv", "json")
LIMIT_MAX = 50000


@dataclass
class Listed:
    address: str
    first_seen: object
    last_seen: object
    severity: str
    incidents: int = 0
    clients: set = field(default_factory=set)
    rules: set = field(default_factory=set)


def _never():
    """Networks no export lists: the manager's own addresses and `feeds.never`."""
    nets = []
    for value in [*(config.value("hosts") or []), *config.trusted_proxies(),
                  *(config.value("feeds.never") or [])]:
        try:
            nets.append(ip_network(str(value), strict=False))
        except ValueError:
            continue  # A host name.
    return nets


def listable(address: str, never=None) -> bool:
    """Whether `address` may be listed: a public address outside the manager's own and `feeds.never`."""
    try:
        ip = ip_address(address)
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in net for net in (_never() if never is None else never))


def incidents(clients=None, min_severity="high", days=30):
    """The incidents an export may draw on: network sources, at or above `min_severity`, seen in the last `days`,
    of `clients` (None: all), not resolved as no threat; newest first."""
    rows = Incident.objects.filter(source_kind="peer", last_seen__gte=timezone.now() - timedelta(days=days),
                                   severity__in=SEVERITIES[SEVERITIES.index(min_severity):],
                                   client__archived=False).exclude(resolution__in=NOT_LISTED)
    if clients is not None:
        rows = rows.filter(client_id__in=clients)
    return rows.order_by("-last_seen", "-pk")


def _expected():
    """{(client, address)} of every active expected source."""
    now = timezone.now()
    marks = ExpectedSource.objects.filter(withdrawn__isnull=True).filter(Q(until__isnull=True) | Q(until__gt=now))
    return {(client, str(ip_address(address))) for client, address in marks.values_list("client_id", "address")}


def seen_by(rows, least: int) -> set | None:
    """The sources of the incidents `rows` that at least `least` agents or sensors saw, or the manager itself (a canary
    token, whose sensor is a stand-in of ours); None when one is enough."""
    if least < 2:
        return None
    found = (Finding.objects.filter(incident__in=rows.order_by()).values("incident__source")
             .annotate(agents=Count("evidence__sensor", distinct=True),
                       ours=Count("pk", filter=Q(evidence__sensor__credential__startswith="!")))
             .filter(Q(agents__gte=least) | Q(ours__gt=0)))
    return set(found.values_list("incident__source", flat=True))


def addresses(clients=None, min_severity="high", days=30, limit=10000, min_sensors=1) -> list[Listed]:
    """The addresses a blocklist lists, most recently seen first, at most `limit`."""
    enough = seen_by(incidents(clients, min_severity, days), min_sensors)
    never, expected = _never(), _expected()
    found: dict[str, Listed] = {}
    rows = incidents(clients, min_severity, days).values_list("pk", "source", "client_id", "severity", "opened",
                                                              "last_seen")
    for pk, source, client, severity, opened, last_seen in rows.iterator(chunk_size=2000):
        if (client, source) in expected or enough is not None and source not in enough or not listable(source, never):
            continue
        entry = found.get(source)
        if entry is None:
            if len(found) >= min(limit, LIMIT_MAX):
                continue
            entry = found[source] = Listed(source, opened, last_seen, severity)
        entry.first_seen, entry.last_seen = min(entry.first_seen, opened), max(entry.last_seen, last_seen)
        if SEVERITIES.index(severity) > SEVERITIES.index(entry.severity):
            entry.severity = severity
        entry.incidents += 1
        entry.clients.add(client)
    if found:
        incident_rules = Finding.objects.filter(incident__source__in=list(found),
                                                incident__in=incidents(clients, min_severity, days))
        for source, rule in incident_rules.values_list("incident__source", "rule").distinct():
            found[source].rules.add(rule)
    return sorted(found.values(), key=lambda e: (e.last_seen, e.address), reverse=True)


def render(rows: list[Listed], fmt: str, name: str) -> tuple[str, str]:
    """(body, content type) of a blocklist: `txt` is one address per line (Palo Alto EDL, FortiGate external
    threat feed, pfSense URL table and OPNsense alias all read it), `csv` and `json` carry when, how bad and why."""
    if fmt == "txt":
        stamp = timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ")
        lines = [f"# Deceptionfield blocklist {name}: {len(rows)} addresses, {stamp}"]
        lines += [row.address for row in rows]
        return "\n".join(lines) + "\n", "text/plain; charset=utf-8"
    records = [{"address": row.address, "first_seen": row.first_seen.isoformat(), "last_seen": row.last_seen.isoformat(),
                "severity": row.severity, "incidents": row.incidents, "clients": len(row.clients),
                "rules": sorted(row.rules)} for row in rows]
    if fmt == "json":
        return json.dumps({"name": name, "generated": timezone.now().isoformat(), "addresses": records},
                          separators=(",", ":")), "application/json"
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["address", "first_seen", "last_seen", "severity", "incidents", "clients", "rules"])
    for r in records:
        writer.writerow([r["address"], r["first_seen"], r["last_seen"], r["severity"], r["incidents"], r["clients"],
                         " ".join(r["rules"])])
    return out.getvalue(), "text/csv; charset=utf-8"


# MISP ------------------------------------------------------------------------------------------------------------

THREAT_LEVEL = {"critical": 1, "high": 1, "medium": 2, "low": 3}
TLP_COLOUR = {"tlp:clear": "#FFFFFF", "tlp:white": "#FFFFFF", "tlp:green": "#33FF00", "tlp:amber": "#FFC000",
              "tlp:amber+strict": "#FFC000", "tlp:red": "#FF0033"}


def _orgc():
    from .models import Organization
    org = Organization.objects.order_by("pk").first()
    name = (org.name if org else "") or "Deceptionfield"
    return {"name": name[:255], "uuid": str(uuid.uuid5(NAMESPACE, f"org:{org.pk if org else 0}"))}


def _tags(rules) -> list[dict]:
    from .insights import technique
    tlp = config.value("feeds.misp_tlp")
    tags = [{"name": tlp, "colour": TLP_COLOUR.get(tlp, "#FFC000")}]
    seen = set()
    for rule in sorted(rules):
        for tid in getattr(lookup(rule), "attack", ()) or ():
            if tid in seen:
                continue
            seen.add(tid)
            name, _ = technique(tid)
            tags.append({"name": f'misp-galaxy:mitre-attack-pattern="{name} - {tid}"' if name else f"mitre-attack:{tid}",
                         "colour": "#0088CC"})
    return tags


def _event_uuid(incident) -> str:
    return str(uuid.uuid5(NAMESPACE, f"incident:{incident.uid}"))


def misp_events():
    """The incidents the MISP feed shares: its `feeds.misp_*` settings, public addresses only, no expected source."""
    never, expected = _never(), _expected()
    rows = incidents(None, config.value("feeds.misp_min_severity"), config.value("feeds.misp_days"))
    enough = seen_by(rows, config.value("feeds.misp_min_sensors"))
    if enough is not None:
        rows = rows.filter(source__in=enough)
    return [row for row in rows[:LIMIT_MAX] if (row.client_id, row.source) not in expected
            and listable(row.source, never)]


def misp_manifest() -> dict:
    """manifest.json of the MISP feed: one entry per event, as MISP's feed reader expects."""
    rows = misp_events()
    rules = _rules_of(rows)
    orgc = _orgc()
    return {_event_uuid(row): {"Orgc": orgc, "Tag": _tags(rules.get(row.pk, ())), "info": _info(row, rules),
                               "date": row.opened.date().isoformat(), "analysis": 2,
                               "threat_level_id": THREAT_LEVEL[row.severity],
                               "timestamp": str(int(row.last_seen.timestamp()))} for row in rows}


def _rules_of(rows) -> dict[int, set]:
    found: dict[int, set] = {}
    for incident, rule in Finding.objects.filter(incident__in=[row.pk for row in rows]).values_list("incident", "rule"):
        found.setdefault(incident, set()).add(rule)
    return found


def _info(row, rules) -> str:
    titles = sorted({getattr(lookup(rule), "title", rule) for rule in rules.get(row.pk, ())})
    return f"Decoy activity from {row.source}: {', '.join(titles) or 'decoy touched'}"[:255]


def _attribute(event: str, kind: str, category: str, value: str, to_ids: bool, at, comment="") -> dict:
    return {"uuid": str(uuid.uuid5(NAMESPACE, f"{event}:{kind}:{value}")), "type": kind, "category": category,
            "value": value, "to_ids": to_ids, "timestamp": str(int(at.timestamp())), "comment": comment,
            "distribution": "5"}


def misp_event(event_uuid: str) -> dict | None:
    """{uuid}.json of the MISP feed, or None when the feed does not share it."""
    row = next((r for r in misp_events() if _event_uuid(r) == event_uuid), None)
    if row is None:
        return None
    rules = _rules_of([row])
    attributes = [_attribute(event_uuid, "ip-src", "Network activity", row.source, True, row.last_seen,
                             "touched a decoy")]
    observations = Observation.objects.filter(finding__incident=row).values_list("detail", flat=True)[:500]
    seen = set()
    for detail in observations:
        if not isinstance(detail, dict):
            continue
        http = detail.get("http") if isinstance(detail.get("http"), dict) else {}
        agent = (http.get("headers") or {}).get("user-agent") if isinstance(http.get("headers"), dict) else None
        session = detail.get("session") if isinstance(detail.get("session"), dict) else {}
        payload = detail.get("payload") if isinstance(detail.get("payload"), dict) else {}
        candidates = [("user-agent", "Network activity", agent, False)]
        candidates += [("url", "Network activity", url, False) for url in (session.get("urls") or [])
                       if isinstance(url, str)]
        if isinstance(payload.get("sha256"), str):
            candidates.append(("sha256", "Payload delivery", payload["sha256"], True))
        for kind, category, value, to_ids in candidates:
            if isinstance(value, str) and value and (kind, value) not in seen and len(seen) < 200:
                seen.add((kind, value))
                attributes.append(_attribute(event_uuid, kind, category, value[:1024], to_ids, row.last_seen))
    return {"Event": {"uuid": event_uuid, "info": _info(row, rules), "date": row.opened.date().isoformat(),
                      "analysis": 2, "threat_level_id": THREAT_LEVEL[row.severity], "published": True,
                      "timestamp": str(int(row.last_seen.timestamp())), "Orgc": _orgc(),
                      "Tag": _tags(rules.get(row.pk, ())), "Attribute": attributes}}


def misp_hashes() -> str:
    """hashes.csv of the MISP feed: the MD5 of each attribute's value and its event, for MISP's correlation."""
    lines = []
    for row in misp_events():
        event = misp_event(_event_uuid(row))
        for attribute in event["Event"]["Attribute"] if event else []:
            lines.append(f"{hashlib.md5(attribute['value'].encode()).hexdigest()},{event['Event']['uuid']}")
    return "\n".join(lines) + ("\n" if lines else "")


# Suricata --------------------------------------------------------------------------------------------------------

# Content rules for the attacks the decoys recognise (agent/internal/listener), written from the same patterns.
EXPLOIT_RULES = {
    # On any port: a decoy's service is often moved, and so is the real one (OPS-103). Each rule carries enough of
    # its protocol to stay specific there. Redis clients send RESP (an array: `*` first), each word on its own line
    # after a length, so words are matched near each other.
    "redis-rogue-master": ("tcp", "any", "Redis SLAVEOF or REPLICAOF (rogue master)",
                           'content:"*"; depth:1; pcre:"/(SLAVEOF|REPLICAOF)/i";', "attempted-admin"),
    "redis-module-load": ("tcp", "any", "Redis MODULE LOAD",
                          'content:"*"; depth:1; content:"MODULE"; nocase; content:"LOAD"; nocase; distance:0; within:16;', "attempted-admin"),
    "redis-file-write": ("tcp", "any", "Redis CONFIG SET dir or dbfilename",
                         'content:"*"; depth:1; content:"CONFIG"; nocase; content:"SET"; nocase; distance:0; within:16; '
                         'pcre:"/SET.{0,16}(dir|dbfilename)/is";', "attempted-admin"),
    "docker-container-create": ("tcp", "any", "Docker API container create from outside",
                                'content:"POST"; depth:4; content:"/containers/create"; distance:0;', "attempted-admin"),
    "docker-host-escape": ("tcp", "any", "Docker API container create with host access",
                           'content:"/containers/create"; content:"|22|Privileged|22|:true"; nocase; distance:0;',
                           "attempted-admin"),
    "elasticsearch-script-exec": ("tcp", "any", "Elasticsearch script with Runtime or exec",
                                  'content:"|22|script|22|"; pcre:"/(Runtime|exec)/";', "web-application-attack"),
    "postgres-command-exec": ("tcp", "any", "PostgreSQL COPY FROM PROGRAM",
                              'content:"PROGRAM"; nocase; pcre:"/(FROM|TO)\\s+PROGRAM/i";', "attempted-admin"),
    "mysql-file-access": ("tcp", "any", "MySQL INTO OUTFILE or LOAD_FILE", 'pcre:"/(INTO\\s+OUTFILE|LOAD_FILE\\s*\\()/i";',
                          "attempted-admin"),
    # An adb OPEN message: the command, 16 bytes on its magic (the command's complement), then the service. A real
    # client sends CNXN first, and "shell,v2,...:" for a v2 shell, so neither is anchored (VER-012).
    "adb-shell-exec": ("tcp", "any", "Android debug bridge shell download",
                       'content:"OPEN"; content:"|b0 af ba b1|"; distance:16; within:4; content:"shell"; distance:0; '
                       'within:5; pcre:"/^[^\\x00]{0,1024}?(wget|curl|pm install)/R";', "attempted-admin"),
}
IP_RULE_CHUNK = 200


def content_rule(name: str, base: int, rev: int) -> str:
    """The content rule for the attack `name` (an EXPLOIT_RULES key)."""
    n = list(EXPLOIT_RULES).index(name)
    proto, port, msg, body, classtype = EXPLOIT_RULES[name]
    return (f'alert {proto} $EXTERNAL_NET any -> $HOME_NET {port} (msg:"Deceptionfield: {msg}"; '
            f'flow:to_server,established; {body} classtype:{classtype}; sid:{base + 1000 + n}; rev:{rev};)')


def suricata_rules() -> str:
    """Suricata rules: reputation rules for the addresses `feeds.suricata_*` selects, 200 to a rule, and a content
    rule for each attack the decoys saw in that time. sids from `feeds.suricata_sid` (the local range,
    1000000-1999999, by default): addresses at +0, content rules at +1000 in EXPLOIT_RULES order; `rev` is the day
    the file was made, so an updater sees a change."""
    base, days = config.value("feeds.suricata_sid"), config.value("feeds.suricata_days")
    rows = addresses(None, config.value("feeds.suricata_min_severity"), days, limit=20000)
    rev = (timezone.now().date() - timezone.now().date().replace(year=2024, month=1, day=1)).days
    stamp = timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    out = [f"# Deceptionfield rules, {stamp}: {len(rows)} addresses that touched a decoy in {days} days"]
    for i in range(0, len(rows), IP_RULE_CHUNK):
        chunk = ",".join(row.address for row in rows[i:i + IP_RULE_CHUNK])
        out.append(f'alert ip [{chunk}] any -> $HOME_NET any (msg:"Deceptionfield: traffic from an address that '
                   f'touched a decoy ({i // IP_RULE_CHUNK + 1})"; classtype:misc-attack; sid:{base + i // IP_RULE_CHUNK}; '
                   f'rev:{rev}; metadata:created_at {stamp[:10]};)')
    seen = set()
    since = timezone.now() - timedelta(days=days)
    for detail in Observation.objects.filter(observed__gte=since, detail__session__exploit__isnull=False).values_list(
            "detail__session__exploit", flat=True).distinct():
        seen.add(detail)
    out.extend(content_rule(name, base, rev) for name in EXPLOIT_RULES if name in seen)
    return "\n".join(out) + "\n"


# Prometheus ------------------------------------------------------------------------------------------------------

def metrics() -> str:
    """The Prometheus text exposition of the manager's state: counts, not names (no client, site or address)."""

    from . import upkeep
    from .models import Delivery, Heartbeat, Sensor
    now = timezone.now()
    lines = []

    def metric(name, kind, help_text, samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            text = ",".join(f'{k}="{v}"' for k, v in labels.items())
            lines.append(f"{name}{{{text}}} {value}" if text else f"{name} {value}")

    day = now - timedelta(days=1)
    metric("deceptionfield_observations_last_day", "gauge", "Decoy events stored in the last 24 hours.",
           [({}, Observation.objects.filter(ingested__gte=day).count())])
    metric("deceptionfield_findings_last_day", "gauge", "Findings raised in the last 24 hours, by severity.",
           [({"severity": s}, n) for s, n in Finding.objects.filter(evidence__ingested__gte=day)
            .values_list("severity").annotate(n=Count("pk")).order_by("severity")])
    metric("deceptionfield_incidents", "gauge", "Incidents by state and severity.",
           [({"state": st, "severity": sv}, n) for st, sv, n in Incident.objects.values_list("state", "severity")
            .annotate(n=Count("pk")).order_by("state", "severity")])
    metric("deceptionfield_deliveries", "gauge", "Deliveries by state.",
           [({"state": st}, n) for st, n in Delivery.objects.values_list("state").annotate(n=Count("pk"))
            .order_by("state")])
    fresh = now - timedelta(minutes=10)
    metric("deceptionfield_sensors", "gauge", "Sensors that reported in the last 10 minutes (recent) and the rest (stale).",
           [({"seen": "recent"}, Sensor.objects.filter(seen__gte=fresh).count()),
            ({"seen": "stale"}, Sensor.objects.exclude(seen__gte=fresh).count())])
    beats = Heartbeat.objects.order_by("service").values_list("service", "at")
    metric("deceptionfield_heartbeat_age_seconds", "gauge", "Seconds since each service last reported.",
           [({"service": service}, int((now - at).total_seconds())) for service, at in beats])
    queue = upkeep._queues(now)
    metric("deceptionfield_delivery_queue", "gauge", "Deliveries due and waiting.", [({}, queue["waiting"])])
    metric("deceptionfield_delivery_lag_seconds", "gauge", "How long the oldest due delivery has waited.",
           [({}, queue["lag_s"])])
    # Every waiting delivery, delayed ones included, since what it carries happened (OPS-106): the queue and lag
    # above count only those due now, so a notice delayed again and again never showed.
    from django.db.models import Min

    from .deliveries import PENDING
    from .health import _WAITING_SINCE
    oldest = Delivery.objects.filter(state__in=PENDING).aggregate(at=Min(_WAITING_SINCE))["at"]
    metric("deceptionfield_delivery_oldest_pending_seconds", "gauge",
           "How long the oldest waiting delivery (queued, delayed or leased) has waited since what it carries happened.",
           [({}, int((now - oldest).total_seconds()) if oldest else 0)])
    return "\n".join(lines) + "\n"
