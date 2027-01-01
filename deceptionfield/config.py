"""Install settings an MSSP admin edits in the console (Settings), with the host config able to pin any of them.

Every setting the manager reads at run time is a key here: a scalar (`fetch.enabled`) or a section (`ai`, the
`[ai.<name>]` profiles). Its value is, in order:

1. **host**: the value in manager.toml (or, for a key that has one, its environment variable). A pinned key is shown
   in the console as "set on the host" and cannot be changed there.
2. **console**: the value an MSSP admin saved (a `Setting` row; audited).
3. **default**: the built-in default.

Only `secret_file` and `[postgres]` are read from the host and nowhere else: the manager needs them to reach the
database these values live in.

A secret typed in the console (an API key, a client secret, a webhook URL) is stored encrypted under the manager's
secret (credentials.fernet) and never shown again. Where a section names a secret by file (`key_file`,
`secret_file`, `url_file`, ...), a console secret stands in that field as `db:<ref>`; destconfig.secret reads either.

Values are cached per process for CACHE_SECONDS; a save clears this process's cache, and another process sees it
within CACHE_SECONDS.
"""
from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from django.conf import settings

CACHE_SECONDS = 10
SECRET_REF = "db:"
# A host file path found in a section saved from the console (0.2.4rc1 let one through): never read or written.
REFUSED_REF = "refused:"
EXPORT_PATH = re.compile(r"exports/[A-Za-z0-9_\-][A-Za-z0-9_.\-]{0,99}")  # Where a console NDJSON archive may write.
_lock = threading.Lock()
_cache: dict[str, Any] = {"at": 0.0, "rows": {}}


@dataclass(frozen=True)
class Key:
    key: str
    section: str  # The console tab.
    label: str
    kind: str  # bool, int, choice, text, url, list, secret, path, file
    default: Any = None
    toml: tuple[str, ...] = ()  # Where manager.toml sets it; () for none.
    attr: str | None = None  # The Django setting that holds its host value or default (tests override these).
    env: str | None = None  # An environment variable that pins it.
    choices: tuple[str, ...] = ()
    low: int | None = None
    high: int | None = None
    help: str = ""
    editable: bool = True  # False: shown, set only by the deployment (paths, compose-wide values).
    restart: str = ""  # Which service must restart for a change to apply, if any.
    check: Callable[[Any, Callable[[str], Any]], None] | None = None  # Cross-field validation.


def _network(value):
    from ipaddress import ip_network
    try:
        return str(ip_network(str(value).strip(), strict=False))
    except ValueError:
        raise ValueError(f"Not an address or network: {str(value)[:60]}") from None


def _self_hosted(value):
    if not value:
        return
    from .ai import config as aiconfig
    if aiconfig.profile(value).hosted:  # ValueError for a name that is not a profile.
        raise ValueError("Decoy replies use only a self-hosted provider")


IMAGE_REF = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
                       r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?")


def _email_destination(value, _other):
    """An enabled organization email destination, by name (OPS-064): any other name would send nothing, silently."""
    if not value:
        return
    from .models import DestinationRevision
    revision = DestinationRevision.objects.filter(scope="org", name=value).order_by("-pk").first()
    if revision is None or revision.config.get("type") != "email":
        raise ValueError(f"No organization email destination is named {value!r}: add one under Destinations first")
    if not revision.enabled:
        raise ValueError(f"The destination {value!r} is turned off: turn it on first")


def _image(value, _other):
    """An OCI image reference (registry/name[:tag][@sha256:digest]): kits put it in a shell command (API-615)."""
    if value and (len(value) > 255 or not IMAGE_REF.fullmatch(value)):
        raise ValueError("Use an image reference such as ghcr.io/owner/name:tag, with no spaces or shell characters")


def _egress(value, other):
    if not (value in ("tor", "direct") or str(value).startswith("socks5://")):
        raise ValueError('Egress must be "tor", "direct" or "socks5://host:port"')
    if value == "direct" and not other("fetch.allow_direct"):
        raise ValueError('"direct" reaches attackers from this host\'s address: allow direct egress first')


def _url(value, _other):
    if value in (None, ""):
        return
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[^\s]*)?", str(value)):
        raise ValueError("Use an http:// or https:// address")


def _hosts(value, _other):
    for host in value:
        if not re.fullmatch(r"(\*|\.?[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*|\[[0-9a-fA-F:]+\])", host):
            raise ValueError(f"Not a host name: {host}")


def _ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(str(value))
    except ValueError:
        raise ValueError("Use an IP address, for example 1.1.1.1") from None


def within(address, networks) -> bool:
    """Whether an address is in one of the networks; an unknown one is in none."""
    from ipaddress import ip_address, ip_network
    try:
        at = ip_address(address or "")
    except ValueError:
        return False
    at = getattr(at, "ipv4_mapped", None) or at
    return any(at in ip_network(n, strict=False) for n in networks)


def _enough_admins(value, other):
    from . import approvals
    approvals.enough(value, other)


def _certificate(value, _other):
    if value is not None:
        from . import backupkey
        backupkey.read(value)


def _authority(text: str) -> str:
    """A CA certificate (or several, an authority with its intermediates) as the TLS library reads it. ValueError says
    what is wrong: found only when the first event was sent, it held up every one of them (C1)."""
    import ssl
    if "PRIVATE KEY" in text:
        raise ValueError("that is a private key: paste the certificate of the authority that signed the server's")
    text = "\n".join(line.strip() for line in text.strip().splitlines()) + "\n"
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=text)
    except (ssl.SSLError, ValueError):
        raise ValueError("that is not a certificate in PEM form. Paste the whole text with its line breaks, from "
                         "-----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----") from None
    return text


def _feeds(value, _other):
    if value is None:
        return
    from .enrich import feeds
    unknown = [f for f in value if f not in feeds.FEEDS]
    if unknown:
        raise ValueError(f"Unknown feeds: {', '.join(unknown)}")


KEYS: dict[str, Key] = {k.key: k for k in (
    # Organization
    Key("public_url", "reachability", "Public address", "url", None, ("public_url",),
        help="The manager's address as the internet reaches it: in agent install commands, canary links and notices",
        check=_url),
    Key("hosts", "reachability", "Allowed host names", "list", ["127.0.0.1", "localhost"], ("hosts",),
        help="Every name the manager is reached by, including the public address's host", check=_hosts),
    Key("secure_cookies", "reachability", "Secure cookies", "bool", False, ("secure_cookies",),
        help="Send sign-in cookies over HTTPS only. Turn on behind an HTTPS entry point"),
    Key("canary.base_url", "reachability", "Canary link base", "url", None, attr="CANARY_BASE_URL",
        env="DF_CANARY_BASE_URL", help="Where URL tokens point, if not the public address", check=_url),
    Key("canary.dns_zone", "reachability", "Canary DNS zone", "text", None, attr="CANARY_DNS_ZONE",
        env="DF_CANARY_DNS_ZONE", editable=False,
        help="Set with DF_CANARY_DNS_ZONE in .env: the DNS responder service reads it too"),
    Key("trusted_proxies", "reachability", "Trusted proxies", "list", [], ("trusted_proxies",), attr="TRUSTED_PROXIES",
        check=lambda v, _o: [_ip(x) for x in v],
        help="Addresses of your own proxies in front of the manager; a token hit through one is credited to the address "
             "it forwards. The bundled Caddy and tunnel are always trusted and need no entry here"),
    Key("console.networks", "reachability", "Console only from these addresses", "list", [], ("console", "networks"),
        check=lambda v, _o: [_network(x) for x in v or []],
        help="Addresses and networks that may open the console, the API and the sign-in page; everyone else is told there "
             "is nothing there. Empty: anyone who can reach it. Canary links and agents are not affected"),
    Key("reachability.resolver", "reachability", "Resolver for the DNS token test", "text", "1.1.1.1",
        help="A public resolver the self-test asks for a name in the canary DNS zone", check=lambda v, _o: _ip(v)),
    # Health and backups
    Key("backups.keep", "maintenance", "Backups to keep", "int", 14, low=1, high=365,
        help="The backup service keeps this many daily backups and deletes older ones"),
    Key("backups.hour", "maintenance", "Backup hour (UTC)", "int", 2, low=0, high=23,
        help="When the daily backup runs"),
    Key("backups.certificate", "maintenance", "Encrypt backups to this certificate", "certificate", None,
        help="Each backup is encrypted so that only the key of this certificate opens it: not this manager, nor whoever "
             "takes a backup. Make both on your own computer (Backups in the documentation) and keep the key off this "
             "host", check=_certificate),
    Key("backups.dir", "maintenance", "Backups folder", "path", "/backups", attr="BACKUPS_DIR", editable=False,
        help="DF_HOME/backups on the host: database dumps and the manager's configuration and secrets"),
    Key("health.notify", "maintenance", "Health notices go to", "choice", "org", choices=("org", "all", "off"),
        help="When a sensor goes silent, a decoy stops serving or a destination fails for longer than the hold: the "
             "organization's chat, email and webhook destinations, the client's own as well, or nowhere"),
    Key("health.hold_minutes", "maintenance", "Hold before a health notice (minutes)", "int", 5, low=1, high=240,
        help="A bad state must last this long before a notice goes out, so a restart sends nothing"),
    Key("health.records", "maintenance", "Health events go to record destinations", "bool", True,
        help="The same changes, to the places findings are recorded: archive files, Elasticsearch, syslog, Splunk and "
             "Sentinel. They are queued and retried as findings are"),
    Key("health.heartbeat_minutes", "maintenance", "Heartbeat record every (minutes)", "int", 0, low=0, high=1440,
        help="A record that says this manager is running, so your SIEM can alert when it stops coming; 0 sends none"),
    Key("updates.check", "maintenance", "Look for new versions", "bool", True, ("updates", "check"),
        help="Once a day the worker asks GitHub for this project's releases, and administrators see when a newer one is "
             "out. The request says nothing about this install; GitHub sees the address it comes from"),
    Key("updates.url", "maintenance", "Where to look for new versions", "url", None, ("updates", "url"),
        help="For an install with no internet: a copy, on your own web server, of what "
             "api.github.com/repos/ahmadjehad2000/deceptionfield/releases answers. Empty asks GitHub", check=_url),
    Key("reach.every_days", "maintenance", "Check reach every (days)", "int", 0, low=0, high=90,
        help="Each client's agents try to open a connection to its other decoys, and send nothing, so you learn when "
             "nobody can reach them any more; 0 never does. Your own firewall or IDS may notice"),
    Key("health.history_days", "maintenance", "Health history kept (days)", "int", 90, low=7, high=730),
    # Capture and research
    Key("capture.default", "capture", "What decoys keep", "choice", "research", ("capture", "default"),
        attr="CAPTURE_DEFAULT", choices=("research", "standard"),
        help="Research keeps cleartext passwords (encrypted) and sessions; a deployment's own setting wins"),
    Key("research.retention_days", "capture", "Research retention (days)", "int", 30, ("research", "retention_days"),
        attr="RESEARCH_RETENTION_DAYS", low=1, high=3650),
    Key("research.replay", "capture", "Record sessions for replay", "bool", True,
        help="Research shells record what the intruder saw and typed, to replay in the console"),
    Key("capture.pcap_retention_days", "capture", "Packet capture retention (days)", "int", 14,
        ("capture", "pcap_retention_days"), attr="PCAP_RETENTION_DAYS", low=1, high=365),
    Key("capture.payload_kb", "capture", "Transcript limit (KB)", "int", 256, ("capture", "payload_kb"),
        attr="PCAP_PAYLOAD_KB", low=1, high=4096),
    Key("capture.pcap_dir", "capture", "Packet capture folder", "path", "/captures", ("capture", "pcap_dir"),
        attr="PCAP_DIR", editable=False, help="A volume of the deployment"),
    # Payload fetching
    Key("fetch.enabled", "fetch", "Fetch payloads", "bool", False, ("fetch", "enabled"), attr="FETCH_ENABLED",
        restart="fetch-worker", help="Fetch what intruders try to download, through Tor; needs the fetch profile"),
    Key("fetch.egress", "fetch", "Egress", "text", "tor", ("fetch", "egress"), attr="FETCH_EGRESS", check=_egress),
    Key("fetch.allow_direct", "fetch", "Allow direct egress", "bool", False, ("fetch", "allow_direct"),
        attr="FETCH_ALLOW_DIRECT"),
    Key("fetch.tor", "fetch", "Tor SOCKS address", "text", "tor:9050", ("fetch", "tor"), attr="FETCH_TOR"),
    Key("fetch.urlhaus_key", "fetch", "URLhaus API key", "secret", None, ("fetch", "urlhaus_key_file"),
        attr="FETCH_URLHAUS_KEY_FILE"),
    Key("fetch.virustotal_key", "fetch", "VirusTotal API key", "secret", None, ("fetch", "virustotal_key_file"),
        attr="FETCH_VIRUSTOTAL_KEY_FILE"),
    Key("fetch.samples_dir", "fetch", "Samples folder", "path", "/samples", ("fetch", "samples_dir"),
        attr="SAMPLES_DIR", editable=False, help="A volume of the deployment"),
    # Enrichment
    Key("enrich.enabled", "enrich", "Enrich sources", "bool", True, ("enrich", "enabled"), attr="ENRICH_ENABLED"),
    Key("enrich.geo", "enrich", "Location detail", "choice", "city", ("enrich", "geo"), attr="ENRICH_GEO",
        choices=("city", "country")),
    Key("enrich.feeds", "enrich", "Blocklist feeds", "list", None, ("enrich", "feeds"), attr="ENRICH_FEEDS",
        help="Empty: every feed whose terms allow it", check=_feeds),
    Key("enrich.ptr", "enrich", "Reverse DNS", "choice", "tor", ("enrich", "ptr"), attr="ENRICH_PTR",
        choices=("tor", "off"), help="Only ever through the fetch worker's Tor"),
    Key("enrich.data_dir", "enrich", "Data folder", "path", "/enrich", ("enrich", "data_dir"), attr="ENRICH_DIR",
        editable=False, help="A volume of the deployment"),
    # AI
    Key("ai_daily_calls", "ai", "AI calls per client per day", "int", 200, ("ai_daily_calls",), low=0, high=100000),
    Key("replies.mode", "ai", "Decoys answer with a self-hosted model", "choice", "auto", ("replies", "mode"),
        choices=("auto", "off"),
        help="auto: once a self-hosted provider is set, decoys with research capture ask it for what a script would "
             "answer the same way every time (an unknown shell command, an unknown web page, a mailbox message, an AI "
             "decoy's completion). A hosted provider is never used. Each client can opt out on its page"),
    Key("replies.provider", "ai", "Provider for decoy replies", "text", "", ("replies", "provider"),
        help="An AI profile of this host that is not hosted. Empty: the organization's AI provider, if it is not "
             "hosted", check=lambda value, other: _self_hosted(value)),
    Key("replies.daily_calls", "ai", "Decoy replies per client per day", "int", 500, ("replies", "daily_calls"),
        low=0, high=100000),
    # Campaigns (campaigns.py)
    Key("campaigns.days", "intel", "Campaign window (days)", "int", 30, low=1, high=365,
        help="Sources are grouped by what they shared over this many days"),
    Key("campaigns.min_sources", "intel", "Sources in a campaign (at least)", "int", 2, low=2, high=1000),
    Key("campaigns.max_sources", "intel", "Common indicator above (sources)", "int", 500, low=10, high=100000,
        help="A tool or password shared by more sources than this links nothing: it is common, not a campaign"),
    # Pull-only exports (feeds.py)
    Key("feeds.never", "intel", "Never list these addresses", "list", [], ("feeds", "never"),
        check=lambda v, _o: [_network(x) for x in v],
        help="Addresses and networks no blocklist, MISP event or rule ever names, besides private ones and the "
             "manager's own: your partners, your scanners"),
    Key("feeds.misp_min_severity", "intel", "MISP feed: lowest severity", "choice", "high", ("feeds", "misp_min_severity"),
        choices=("low", "medium", "high", "critical")),
    Key("feeds.misp_min_sensors", "intel", "MISP feed: agents that saw the address", "int", 1, ("feeds", "misp_min_sensors"), low=1, high=10,
        help="With 2, an agent in an intruder's hands cannot put somebody else's address in the feed by itself. What the manager saw "
             "itself, as a canary token that was opened, counts alone"),
    Key("feeds.misp_days", "intel", "MISP feed: days of incidents", "int", 30, ("feeds", "misp_days"), low=1, high=365),
    Key("feeds.misp_tlp", "intel", "MISP feed: TLP", "choice", "tlp:amber", ("feeds", "misp_tlp"),
        choices=("tlp:clear", "tlp:green", "tlp:amber", "tlp:amber+strict", "tlp:red"),
        help="The Traffic Light Protocol tag every event carries"),
    Key("feeds.suricata_min_severity", "intel", "Suricata rules: lowest severity", "choice", "high",
        ("feeds", "suricata_min_severity"), choices=("low", "medium", "high", "critical")),
    Key("feeds.suricata_days", "intel", "Suricata rules: days of incidents", "int", 30, ("feeds", "suricata_days"),
        low=1, high=365),
    Key("feeds.suricata_sid", "intel", "Suricata rules: first sid", "int", 1910000, ("feeds", "suricata_sid"),
        low=1000000, high=1998000, help="Inside the local range, 1000000 to 1999999; the file uses 2000 sids from it"),
    # Reports
    Key("report_font", "reports", "Report font (TrueType)", "file", None, ("report_font",),
        help="Without one, reports use Helvetica, which draws Latin-1 text only"),
    Key("reports.email_destination", "reports", "Email reports through", "text", None, check=_email_destination,
        help="The name of an organization email destination: each client's monthly report goes, as a PDF, to the "
             "recipients on its Reports tab through that destination's server. Empty sends none"),
    # Agents and sensors
    Key("agent_download_base", "agents", "Agent download mirror", "url", None, ("agent_download_base",),
        check=_url, help="Install commands download agents from here; checksums still come from this manager"),
    Key("sensor_image", "agents", "Sensor image", "text", None, ("sensor_image",), check=_image,
        help="The container image deployment kits name, such as ghcr.io/owner/name:tag"),
    Key("agents.auto_update", "agents", "Update agents automatically", "bool", True, ("agents", "auto_update"),
        help="Agents move to the version this manager bundles, and put their previous binary back when the new one "
             "does not sync. A client's page can pause updates for that client only"),
    Key("agents.update_wait_hours", "agents", "Hours between the first agents and the rest", "int", 24,
        ("agents", "update_wait_hours"), low=0, high=720,
        help="A new version goes to a few agents first, one of each system. The others follow this many hours later, "
             "unless one of the first put it back. 0 updates everyone at once"),
    # Who may do what alone
    Key("approvals.second_admin", "approvals", "A second admin approves", "bool", False, ("approvals", "second_admin"),
        check=_enough_admins, help="One MSSP admin alone cannot show a captured password, change where updates come "
             "from or where the manager is reached, switch updates on for everyone, change single sign-on or turn another "
             "MSSP admin off: another one has to agree first"),
    Key("approvals.quieting", "approvals", "Also for what makes the deception quieter", "bool", False, ("approvals", "quieting"),
        help="With the setting above: another MSSP admin also has to agree before somebody marks a source as expected, switches a "
             "destination off or changes it, changes a client's routing, retires an agent, moves one to another group or applies a plan. Without this, "
             "the organization's destinations are told each time it happens"),
)}

# Sections: whole tables of manager.toml, edited as one value. A field named `*_file` holds a secret's (or a
# certificate's) file on the host; in the console it takes the text itself, stored encrypted.
CERTIFICATES = frozenset({"ca_file"})  # The `*_file` fields that hold a certificate, not a secret.
DATA = frozenset({"subjects"})  # Tables whose keys are somebody else's data (a provider's subjects), not our fields.
SECTIONS: dict[str, dict] = {
    "organization": {"tab": "signin", "label": "Single sign-on (OIDC)"},
    "ai": {"tab": "ai", "label": "AI providers", "named": True},
    "cloud": {"tab": "cloud", "label": "Cloud connectors", "named": True},
    "intelligence": {"tab": "intel", "label": "TAXII collections per site", "named": True},
    "destination_profiles": {"tab": "destinations", "label": "Destination profiles", "named": True},
    "peer_lists": {"tab": "organization", "label": "Known peers per site", "named": True},
    "destinations": {"tab": "destinations", "label": "Install-wide destinations (host only)", "named": True,
                     "editable": False},
}
TABS = (("organization", "Organization"), ("reachability", "Reachability"), ("signin", "Sign-in"),
        ("capture", "Capture and research"), ("fetch", "Payload fetching"), ("enrich", "Enrichment"), ("ai", "AI"), ("cloud", "Cloud connectors"),
        ("destinations", "Destinations"), ("intel", "Threat intel"), ("reports", "Reports"), ("agents", "Agents"), ("approvals", "Approvals"),
        ("maintenance", "Health and backups"))


# --- Reading -------------------------------------------------------------------------------------------------

def _rows() -> dict:
    """{key: Setting} of this install, cached CACHE_SECONDS."""
    now = time.monotonic()
    with _lock:
        if now - _cache["at"] < CACHE_SECONDS:
            return _cache["rows"]
    from .models import Setting
    try:
        rows = {row.key: row for row in Setting.objects.all()}
    except Exception:  # No table yet (before migrate) or no database: the host config and defaults stand.
        rows = {}
    with _lock:
        _cache.update(at=now, rows=rows)
    return rows


def forget():
    with _lock:
        _cache.update(at=0.0, rows={})


def _toml(path):
    node = settings.CONFIG
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def pinned(key: str) -> bool:
    spec = KEYS[key] if key in KEYS else None
    if spec is None:
        return key in settings.CONFIG and SECTIONS.get(key) is not None
    if spec.env and (os.environ.get(spec.env) or "").strip():
        return True
    return bool(spec.toml) and _toml(spec.toml)[0]


def source(key: str) -> str:
    if pinned(key):
        return "host"
    return "console" if key in _rows() else "default"


def value(key: str):
    """The effective value of a scalar key."""
    spec = KEYS[key]
    if not pinned(key):
        row = _rows().get(key)
        if row is not None:
            if spec.kind == "secret":
                return SECRET_REF + key
            return row.value
    return fallback(key)


def fallback(key: str):
    """What a key is once the console's value is dropped: its host value or its default."""
    spec = KEYS[key]
    if spec.attr:
        return getattr(settings, spec.attr)
    found, raw = _toml(spec.toml) if spec.toml else (False, None)
    return raw if found else spec.default


def changed(key: str):
    """When the console's value of a key was saved; None while the host or the default decides."""
    row = None if pinned(key) else _rows().get(key)
    return row and row.updated


def secret(key_or_ref: str) -> str | None:
    """A secret's text: a console secret (by key, or a `db:` ref), or the file a host key names. None when unset."""
    ref = key_or_ref[len(SECRET_REF):] if key_or_ref.startswith(SECRET_REF) else key_or_ref
    if ref in KEYS and pinned(ref):
        path = value(ref)
        if not path:
            return None
        path = settings.CONFIG_PATH.parent / str(path) if not str(path).startswith("/") else path
        return open(path, encoding="utf-8").read().strip() or None
    row = _rows().get(ref) if ref in KEYS else _secret_rows().get(ref)
    if row is None:
        if ref in KEYS and KEYS[ref].attr:
            path = getattr(settings, KEYS[ref].attr)  # A test or bootstrap value: a file path.
            return open(path, encoding="utf-8").read().strip() if path else None
        return None
    from . import services
    return services.capture_cipher().decrypt(row.secret_enc.encode()).decode()


def _secret_rows() -> dict:
    return {key[len("secret:"):]: row for key, row in _rows().items() if key.startswith("secret:")}


def section(name: str) -> dict:
    """The effective value of a section: the host's table when it has one, else the console's, else empty."""
    if name in settings.CONFIG:
        raw = settings.CONFIG.get(name)
        return raw if isinstance(raw, dict) else {}
    row = _rows().get(f"section:{name}")
    return _scrub(dict(row.value)) if row is not None and isinstance(row.value, dict) else {}


def _repoint(node, replaced: dict):
    if isinstance(node, dict):
        return {key: _repoint(item, replaced) for key, item in node.items()}
    if isinstance(node, list):
        return [_repoint(item, replaced) for item in node]
    return replaced.get(node, node) if isinstance(node, str) else node


def _scrub(node):
    """A console section as it may be used: a `*_file` that is not a console secret, or an archive path outside
    exports/, becomes a refused reference that destconfig never reads or writes (stored before 0.2.4rc2)."""
    if not isinstance(node, dict):
        return node
    out = {}
    for key, item in node.items():
        if key.endswith("_file") and isinstance(item, str) and not item.startswith(SECRET_REF):
            out[key] = REFUSED_REF + key
        elif key == "path" and isinstance(item, str) and not EXPORT_PATH.fullmatch(item):
            out[key] = REFUSED_REF + key
        else:
            out[key] = item if key in DATA else _scrub(item)
    return out


def section_source(name: str) -> str:
    if name in settings.CONFIG:
        return "host"
    return "console" if f"section:{name}" in _rows() else "default"


def hidden_names(name: str) -> list[str]:
    """The entries of a section saved in the console that do not apply because manager.toml has the table: one
    `[cloud.x]` block there switches every connector set here off (C4)."""
    row = _rows().get(f"section:{name}") if name in settings.CONFIG else None
    held = settings.CONFIG.get(name)
    return sorted(set(row.value) - set(held if isinstance(held, dict) else ())) if row is not None and isinstance(row.value, dict) else []


def file_bytes(key: str) -> tuple[str, bytes] | None:
    """(name, bytes) of a file setting: the host's path read now, or the console upload."""
    import base64
    if pinned(key):
        path = value(key)
        full = settings.CONFIG_PATH.parent / str(path)
        return full.name, full.read_bytes()
    row = _rows().get(key)
    if row is None or not isinstance(row.value, dict):
        return None
    return row.value["name"], base64.b64decode(row.value["data"])


# --- Writing -------------------------------------------------------------------------------------------------

def _coerce(spec: Key, raw):
    if spec.kind == "bool":
        if not isinstance(raw, bool):
            raise ValueError("Use true or false")
        return raw
    if spec.kind == "int":
        if not isinstance(raw, int) or isinstance(raw, bool) or not spec.low <= raw <= spec.high:
            raise ValueError(f"Use a whole number from {spec.low} to {spec.high}")
        return raw
    if spec.kind == "choice":
        if raw not in spec.choices:
            raise ValueError(f"Use one of: {', '.join(spec.choices)}")
        return raw
    if spec.kind in ("text", "url"):
        if raw is None or raw == "":
            return None
        if not isinstance(raw, str) or len(raw) > 500 or not raw.isprintable():
            raise ValueError("Use printable text, at most 500 characters")
        return raw.strip()
    if spec.kind == "certificate":
        if raw is None or raw == "":
            return None
        if not isinstance(raw, str) or len(raw) > 20_000:
            raise ValueError("Paste a certificate in PEM form")
        return "\n".join(line.strip() for line in raw.strip().splitlines()) + "\n"
    if spec.kind == "list":
        if raw is None:
            return None
        if not isinstance(raw, list) or len(raw) > 100 or not all(isinstance(x, str) and 0 < len(x) <= 253
                                                                    for x in raw):
            raise ValueError("Use a list of short values")
        return [x.strip() for x in raw]
    if spec.kind == "file":
        import base64
        if not (isinstance(raw, dict) and isinstance(raw.get("name"), str) and isinstance(raw.get("data"), str)):
            raise ValueError("Upload a file")
        data = base64.b64decode(raw["data"], validate=True)
        if not 0 < len(data) <= 8 << 20:
            raise ValueError("The file is empty or over 8 MB")
        return {"name": os.path.basename(raw["name"])[:100], "data": raw["data"]}
    raise ValueError("This setting is not set this way")


def checked(key: str, raw):
    """The value `save` would store; ValueError when the key is pinned, read-only or the value is not valid. Checked
    before a second admin is asked too, so nobody is asked to agree to what cannot be saved."""
    spec = KEYS.get(key)
    if spec is None:
        raise ValueError("Unknown setting")
    if not spec.editable:
        raise ValueError("This setting is set by the deployment, not here")
    if pinned(key):
        raise ValueError("This setting is pinned in manager.toml; change it there")
    if spec.kind == "secret":
        if not isinstance(raw, str) or not 0 < len(raw.strip()) <= 4000:
            raise ValueError("Enter the secret")
        return raw.strip()
    new = _coerce(spec, raw)
    if spec.check:
        spec.check(new, lambda other: value(other))
    return new


def save(actor: str, key: str, raw) -> None:
    """Set a scalar key from the console; audited (a secret's value never is). ValueError as `checked` says."""
    from django.utils import timezone

    from . import audit, services
    from .models import Setting
    new = checked(key, raw)
    spec = KEYS[key]
    if spec.kind == "secret":
        Setting.objects.update_or_create(key=key, defaults={
            "value": None, "secret_enc": services.capture_cipher().encrypt(new.encode()).decode(),
            "updated_by": actor[:150], "updated": timezone.now()})
        detail = {"secret": "changed"}
    else:
        Setting.objects.update_or_create(key=key, defaults={"value": new, "secret_enc": "", "updated_by": actor[:150],
                                                            "updated": timezone.now()})
        detail = {"value": "(file)" if spec.kind == "file" else new}
    forget()
    audit.record(actor, "setting.change", client=None, target_type="setting", target_id=key, detail=detail)


def reset(actor: str, key: str) -> None:
    """Drop the console's value: the host value or the default stands again. Audited."""
    from . import audit
    from .models import Setting
    if key not in KEYS and not key.startswith("section:"):
        raise ValueError("Unknown setting")
    if key in KEYS and not KEYS[key].editable:
        raise ValueError("This setting is set by the deployment, not here")
    deleted, _ = Setting.objects.filter(key=key).delete()
    forget()
    if deleted:  # Nothing dropped is nothing to audit (OPS-066). A pinned key's hidden console value can be dropped.
        audit.record(actor, "setting.reset", client=None, target_type="setting", target_id=key)


def checked_section(name: str, raw: dict, validate: Callable[[dict], None] | None = None) -> tuple[dict, dict, dict]:
    """What `save_section` would store: the value, its new secrets by reference, and the references these replace.
    ValueError when pinned, read-only or invalid. Nothing is stored."""
    import secrets as _secrets
    spec = SECTIONS.get(name)
    if spec is None or not spec.get("editable", True):
        raise ValueError("This section is not set here")
    if name in settings.CONFIG:
        raise ValueError("This section is pinned in manager.toml; change it there")
    if not isinstance(raw, dict) or len(repr(raw)) > 200_000:
        raise ValueError("Use an object")
    stored, new_secrets = {}, {}
    before = section(name) if section_source(name) == "console" else {}
    replaced = {}  # old db: ref -> the new one entered at the same place (a secret typed again, or rotated)

    def _at(node, path):
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
        return node

    def walk(node, path):
        if not isinstance(node, dict):
            return node
        out = {}
        for key, item in node.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", key):
                raise ValueError(f"Not a valid name: {key!r}"[:120])
            if key.endswith("_file") and isinstance(item, dict) and set(item) == {"secret"}:
                text = str(item["secret"]).strip()
                certificate = key in CERTIFICATES
                if not 0 < len(text) <= (50_000 if certificate else 8000):
                    raise ValueError(f"{'.'.join(path + [key])}: enter the {'certificate' if certificate else 'secret'}")
                if certificate:
                    try:
                        text = _authority(text)
                    except ValueError as wrong:
                        raise ValueError(f"{'.'.join(path + ['CA certificate'])}: {wrong}") from None
                ref = f"{name}.{'.'.join(path + [key])}.{_secrets.token_hex(4)}"
                new_secrets[ref] = text
                out[key] = SECRET_REF + ref
                old = _at(before, path + [key])
                if isinstance(old, str) and old.startswith(SECRET_REF):
                    replaced[old] = out[key]
            elif key.endswith("_file") and isinstance(item, str) and item.startswith(SECRET_REF):
                if item[len(SECRET_REF):] not in _secret_rows():
                    raise ValueError(f"{'.'.join(path + [key])}: the stored secret is gone; enter it again")
                out[key] = item
            elif key.endswith("_file") and item is not None:
                # A path would make the manager read any host file and send it on (OPS-069): host files are named
                # only in manager.toml, by whoever runs the host.
                raise ValueError(f"{'.'.join(path + [key])}: enter the secret itself; a file on the host can be "
                                 "named only in manager.toml")
            elif key == "path" and isinstance(item, str) and not EXPORT_PATH.fullmatch(item):
                raise ValueError(f"{'.'.join(path + [key])}: an archive set here is written under exports/, "
                                 "for example exports/notices.ndjson")
            else:
                out[key] = item if key in DATA else walk(item, path + [key])
        return out
    stored = walk(raw, [])
    if validate:
        validate(stored)
    return stored, new_secrets, replaced


def save_section(actor: str, name: str, raw: dict, validate: Callable[[dict], None] | None = None) -> dict:
    """Set a whole section from the console. A secret field may be given as {"secret": "..."} (stored encrypted,
    the field becomes `db:<ref>`), or left as the `db:` ref it already holds. Returns the stored value (secrets as
    refs). ValueError as `checked_section` says."""
    from django.utils import timezone

    from . import audit, services
    from .models import Setting
    stored, new_secrets, replaced = checked_section(name, raw, validate)
    spec = SECTIONS[name]
    now = timezone.now()
    cipher = services.capture_cipher()
    for ref, text in new_secrets.items():
        Setting.objects.create(key=f"secret:{ref}", value=None, secret_enc=cipher.encrypt(text.encode()).decode(),
                               updated_by=actor[:150], updated=now)
    Setting.objects.update_or_create(key=f"section:{name}", defaults={"value": stored, "secret_enc": "",
                                                                      "updated_by": actor[:150], "updated": now})
    # Destinations saved with a profile keep a copy of its fields: a secret entered again replaces the old one there
    # too, and a secret a saved destination still names is never deleted (OPS-082).
    from .models import DestinationRevision
    revisions = list(DestinationRevision.objects.all()) if name == "destination_profiles" else []
    for revision in revisions:
        moved = _repoint(revision.config, replaced)
        if moved != revision.config:
            DestinationRevision.objects.filter(pk=revision.pk).update(config=moved)
            revision.config = moved
    # Secrets no longer named anywhere in the section, or by a saved destination, are deleted.
    used = set(re.findall(r"db:([A-Za-z0-9_.\-]+)", repr(stored) + repr([r.config for r in revisions])))
    Setting.objects.filter(key__startswith=f"secret:{name}.").exclude(
        key__in=[f"secret:{ref}" for ref in used]).delete()
    forget()
    audit.record(actor, "setting.change", client=None, target_type="setting", target_id=f"section:{name}",
                 detail={"names": sorted(stored)[:50] if spec.get("named") else None})
    return stored


# --- Hosts ---------------------------------------------------------------------------------------------------

_links = {"at": -CACHE_SECONDS, "hosts": ()}


def forget_link_hosts() -> None:
    """Read them again at the next request of this process."""
    _links["at"] = -CACHE_SECONDS


def _link_hosts() -> tuple:
    """The host names canary links point at: the install's link base and each client's own (tenancy.set_canary_base).
    A link whose name the manager refused would never fire. Cached as the settings are."""
    now = time.monotonic()
    if now - _links["at"] >= CACHE_SECONDS:
        from urllib.parse import urlsplit

        from .models import Client
        bases = [value("canary.base_url"), *Client.objects.exclude(canary_base="").filter(archived=False).values_list("canary_base", flat=True)]
        _links.update(at=now, hosts=tuple({host for base in bases if base and (host := urlsplit(base).hostname)}))
    return _links["hosts"]


class AllowedHosts(list):
    """ALLOWED_HOSTS that also takes the console's host names: Django checks a request's Host against it."""

    def __iter__(self):
        yield from super().__iter__()
        try:
            extra = _rows().get("hosts")
        except Exception:
            extra = None
        if extra is not None and isinstance(extra.value, list) and not pinned("hosts"):
            yield from extra.value
        try:
            public = value("public_url")
        except Exception:
            public = None
        if public:
            from urllib.parse import urlsplit
            host = urlsplit(public).hostname
            if host:
                yield host
        try:
            links = _link_hosts()
        except Exception:  # No table yet (before migrate) or no database: the host config stands.
            links = ()
        yield from links


def trusted_proxies() -> list[str]:
    """The proxies whose X-Forwarded-For entry names a token hit's caller: the bundled entry points (DF_TRUSTED_PROXIES,
    set by compose.yaml) and the ones listed in Settings or manager.toml."""
    return list(dict.fromkeys([*settings.BUILTIN_PROXIES, *(value("trusted_proxies") or [])]))


EFFECTIVE = {  # Keys whose value in effect is more than what is set: shown beside the setting.
    "trusted_proxies": trusted_proxies,
    "hosts": lambda: list(dict.fromkeys(settings.ALLOWED_HOSTS)),
}


def describe(key: str) -> dict:
    spec = KEYS[key]
    current = value(key)
    if spec.kind == "secret":
        shown = {"set": bool(current)}
    elif spec.kind == "file":
        shown = {"name": (current or {}).get("name")} if isinstance(current, dict) else (
            {"name": str(current)} if current else None)
    elif spec.kind == "path":
        shown = str(current) if current is not None else None
    else:
        shown = current
    return {"key": key, "label": spec.label, "kind": spec.kind, "help": spec.help, "choices": list(spec.choices),
            "low": spec.low, "high": spec.high, "value": shown, "source": source(key),
            "editable": spec.editable and not pinned(key), "restart": spec.restart, "tab": spec.section,
            "effective": EFFECTIVE[key]() if key in EFFECTIVE else None, "shadowed": _shadowed(key)}


def _shadowed(key: str):
    """While manager.toml pins a key: the console value it hides, which applies again once the pin goes (OPS-140).
    None when there is none; a secret only as set."""
    if not pinned(key):
        return None
    row = _rows().get(key)
    if row is None:
        return None
    return {"set": True} if KEYS[key].kind == "secret" else {"value": row.value}
