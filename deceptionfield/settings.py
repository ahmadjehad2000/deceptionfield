import os
import tomllib
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from deceptionfield import canarydns  # Stdlib only: the zone rule lives with the responder.

ROOT = Path(__file__).resolve().parent


def config_path() -> Path:
    """The manager config file, named by DECEPTIONFIELD_CONFIG."""
    value = os.environ.get("DECEPTIONFIELD_CONFIG")
    if not value:
        raise ImproperlyConfigured("Set DECEPTIONFIELD_CONFIG to the manager config file")
    return Path(value).resolve()


def canary_dns_zone(value: str | None) -> str | None:
    """DF_CANARY_DNS_ZONE by the responder's rule (canarydns.zone_name); None when unset or blank."""
    try:
        return canarydns.zone_name(value)
    except ValueError as exc:
        raise ImproperlyConfigured(str(exc)) from None


CONFIG_PATH = config_path()
CONFIG = tomllib.loads(CONFIG_PATH.read_text("utf-8"))
SECRET_KEY = (CONFIG_PATH.parent / CONFIG["secret_file"]).read_text().strip()
db = CONFIG["postgres"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": db["name"],
    "USER": db["user"], "PASSWORD": (CONFIG_PATH.parent / db["password_file"]).read_text().strip(),
    "HOST": db["host"], "PORT": db["port"], "CONN_MAX_AGE": 60, "CONN_HEALTH_CHECKS": True}}
from deceptionfield.config import AllowedHosts  # noqa: E402  The console adds host names (config.py).
ALLOWED_HOSTS = AllowedHosts(CONFIG.get("hosts", ["127.0.0.1", "localhost"]))
DEBUG = False
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                  "django.contrib.staticfiles", "deceptionfield.apps.DeceptionfieldConfig"]
AUDIT_LOG = False  # A service sets it (cli.py): each audit entry is a line of its log too. A command's output stays its own.
SERVES = "manager"  # Which service this process is: `public` under `manager --only public`.
MIDDLEWARE = ["deceptionfield.middleware.ConsoleNetworks", "django.middleware.security.SecurityMiddleware",
              "deceptionfield.middleware.NulGuard",
              "whitenoise.middleware.WhiteNoiseMiddleware",
              "django.contrib.sessions.middleware.SessionMiddleware", "django.middleware.common.CommonMiddleware",
              "django.middleware.csrf.CsrfViewMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware",
              "django.middleware.clickjacking.XFrameOptionsMiddleware", "deceptionfield.middleware.MfaGate",
              "deceptionfield.middleware.SettingsCookies", "deceptionfield.upkeep.Beat"]
ROOT_URLCONF = "deceptionfield.urls"
TEMPLATES = [{"BACKEND":"django.template.backends.django.DjangoTemplates", "APP_DIRS":True,
              "OPTIONS":{"context_processors":["django.template.context_processors.request",
                                               "django.contrib.auth.context_processors.auth"]}}]
STATIC_URL = "/static/"
STATIC_ROOT = ROOT / "static"
AGENT_DIR = STATIC_ROOT / "agent"  # Agent binaries and SHA256SUMS, built into the image.
CONSOLE_DIR = STATIC_ROOT / "console"  # The built console; index.html is served at /app/.
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
TIME_ZONE = "UTC"
USE_TZ = True
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/app/"
LOGOUT_REDIRECT_URL = "/login/"
DATA_UPLOAD_MAX_MEMORY_SIZE = 512 * 1024
SESSION_COOKIE_SAMESITE = "Lax" if CONFIG.get("organization") else "Strict"
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = bool(CONFIG.get("secure_cookies",False))
CSRF_COOKIE_SAMESITE = "Strict"
# Canary tokens: a DNS token is `<ident>.<zone>`; a URL token is under CANARY_BASE_URL, else public_url, else the
# address of the request that shows it.
CANARY_DNS_ZONE = canary_dns_zone(os.environ.get("DF_CANARY_DNS_ZONE"))
CANARY_BASE_URL = os.environ.get("DF_CANARY_BASE_URL", "").strip() or None
# The public entry point (Caddy or the Cloudflare tunnel) at a fixed address on its own network: a token hit's source is
# the right-most X-Forwarded-For address only when the request came from one of these (canaryhttp._source).
BACKUPS_DIR = os.environ.get("DF_BACKUPS_DIR", "/backups")
BUILTIN_PROXIES = [p.strip() for p in os.environ.get("DF_TRUSTED_PROXIES", "").split(",") if p.strip()]
TRUSTED_PROXIES = list(CONFIG.get("trusted_proxies", []))  # Yours, besides the built-in ones: Settings, Reachability.
# What protocol decoys capture: `research` (the default) keeps cleartext passwords (encrypted), commands and file
# hashes for RESEARCH_RETENTION_DAYS; `standard` keeps who signed in and the shape of what they tried. A sensor's
# own setting (Sensor.capture) wins over this one.
CAPTURE_DEFAULT = str(CONFIG.get("capture", {}).get("default", "research"))
if CAPTURE_DEFAULT not in ("standard", "research"):
    raise ValueError("[capture] default must be standard or research")
# Opt-in packet capture (packets.py, docs/packet-capture.md): the slices agents upload are kept encrypted in
# PCAP_DIR for PCAP_RETENTION_DAYS; a transcript shows at most PCAP_PAYLOAD_KB of a slice's payload.
_capture = CONFIG.get("capture", {})
PCAP_DIR = Path(_capture.get("pcap_dir", "/captures"))
PCAP_RETENTION_DAYS = int(_capture.get("pcap_retention_days", 14))
if not 1 <= PCAP_RETENTION_DAYS <= 365:
    raise ValueError("[capture] pcap_retention_days must be 1 to 365")
PCAP_PAYLOAD_KB = int(_capture.get("payload_kb", 256))
if not 1 <= PCAP_PAYLOAD_KB <= 4096:
    raise ValueError("[capture] payload_kb must be 1 to 4096")
RESEARCH_RETENTION_DAYS = int(CONFIG.get("research", {}).get("retention_days", 30))
if not 1 <= RESEARCH_RETENTION_DAYS <= 3650:
    raise ValueError("[research] retention_days must be 1 to 3650")
# Payload fetching (fetcher.py, docs/payload-fetching.md): a URL a client asked a research decoy to fetch is
# fetched by the fetch worker through FETCH_EGRESS, never from this host's own address unless allow_direct.
_fetch = CONFIG.get("fetch", {})
FETCH_ENABLED = bool(_fetch.get("enabled", False))
FETCH_EGRESS = str(_fetch.get("egress", "tor"))
FETCH_ALLOW_DIRECT = bool(_fetch.get("allow_direct", False))
if not (FETCH_EGRESS in ("tor", "direct") or FETCH_EGRESS.startswith("socks5://")):
    raise ValueError('[fetch] egress must be "tor", "socks5://host:port" or "direct"')
if FETCH_EGRESS == "direct" and not FETCH_ALLOW_DIRECT:
    raise ValueError('[fetch] egress = "direct" reaches attackers from this host\'s address: set allow_direct = true')
FETCH_TOR = str(_fetch.get("tor", "tor:9050"))  # The bundled Tor client's SOCKS address.
SAMPLES_DIR = Path(_fetch.get("samples_dir", "/samples"))
FETCH_URLHAUS_KEY_FILE = CONFIG_PATH.parent / _fetch["urlhaus_key_file"] if _fetch.get("urlhaus_key_file") else None
FETCH_VIRUSTOTAL_KEY_FILE = (CONFIG_PATH.parent / _fetch["virustotal_key_file"]
                             if _fetch.get("virustotal_key_file") else None)
# Source enrichment (deceptionfield/enrich, docs/enrichment.md): the enrich worker downloads open GeoIP/ASN data
# and blocklist feeds into ENRICH_DIR and profiles every source address locally; no address is sent anywhere.
_enrich = CONFIG.get("enrich", {})
ENRICH_ENABLED = bool(_enrich.get("enabled", True))
ENRICH_DIR = Path(_enrich.get("data_dir", "/enrich"))
ENRICH_GEO = str(_enrich.get("geo", "city"))
if ENRICH_GEO not in ("city", "country"):
    raise ValueError('[enrich] geo must be "city" or "country"')
ENRICH_FEEDS = _enrich.get("feeds")  # None: the default feeds (enrich.feeds.DEFAULT); else a list of feed ids.
if ENRICH_FEEDS is not None and not (isinstance(ENRICH_FEEDS, list) and all(isinstance(f, str) for f in ENRICH_FEEDS)):
    raise ValueError("[enrich] feeds must be a list of feed ids")
# Reverse DNS goes only through the fetch worker's Tor egress (fetcher.ptr): "tor" or "off".
ENRICH_PTR = str(_enrich.get("ptr", "tor"))
if ENRICH_PTR not in ("tor", "off"):
    raise ValueError('[enrich] ptr must be "tor" or "off"')

