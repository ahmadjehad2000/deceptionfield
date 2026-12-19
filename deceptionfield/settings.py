import os
import tomllib
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from deceptionfield import canarydns  # Stdlib only: the zone rule lives with the responder.

ROOT = Path(__file__).resolve().parent


def config_path() -> Path:
    """DECEPTIONFIELD_CONFIG wins; RUSEFIELD_CONFIG is the 1.x fallback."""
    value = os.environ.get("DECEPTIONFIELD_CONFIG") or os.environ.get("RUSEFIELD_CONFIG")
    if not value:
        raise ImproperlyConfigured("Set DECEPTIONFIELD_CONFIG (or legacy RUSEFIELD_CONFIG) to the manager config file")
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
ALLOWED_HOSTS = CONFIG.get("hosts", ["127.0.0.1", "localhost"])
DEBUG = False
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                  "django.contrib.staticfiles", "deceptionfield.apps.DeceptionfieldConfig"]
MIDDLEWARE = ["django.middleware.security.SecurityMiddleware", "whitenoise.middleware.WhiteNoiseMiddleware",
              "django.contrib.sessions.middleware.SessionMiddleware", "django.middleware.common.CommonMiddleware",
              "django.middleware.csrf.CsrfViewMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware",
              "django.middleware.clickjacking.XFrameOptionsMiddleware"]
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
LOGIN_REDIRECT_URL = "/home/"
LOGOUT_REDIRECT_URL = "/login/"
DATA_UPLOAD_MAX_MEMORY_SIZE = 512 * 1024
SESSION_COOKIE_SAMESITE = "Lax" if CONFIG.get("organization") else "Strict"
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = bool(CONFIG.get("secure_cookies",False))
CSRF_COOKIE_SAMESITE = "Strict"
# Canary tokens: a DNS token is `<ident>.<zone>`; a URL token is under CANARY_BASE_URL, else public_url, else the
# address of the request that shows it.
CANARY_DNS_ZONE = canary_dns_zone(os.environ.get("DF_CANARY_DNS_ZONE"))
CANARY_BASE_URL = os.environ.get("DF_CANARY_BASE_URL", "").strip() or None

