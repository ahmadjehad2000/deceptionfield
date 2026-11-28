import os
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ["DECEPTIONFIELD_CONFIG"]).resolve()
CONFIG = tomllib.loads(CONFIG_PATH.read_text("utf-8"))
SECRET_KEY = (CONFIG_PATH.parent / CONFIG["secret_file"]).read_text().strip()
db = CONFIG["postgres"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": db["name"],
    "USER": db["user"], "PASSWORD": (CONFIG_PATH.parent / db["password_file"]).read_text().strip(),
    "HOST": db["host"], "PORT": db["port"], "CONN_MAX_AGE": 60, "CONN_HEALTH_CHECKS": True}}
if db.get("tls_ca_file"):
    DATABASES["default"]["OPTIONS"] = {
        "sslmode": "verify-full", "sslrootcert": str(CONFIG_PATH.parent / db["tls_ca_file"])}
ALLOWED_HOSTS = CONFIG.get("hosts", ["127.0.0.1", "localhost"])
DEBUG = False
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
                  "django.contrib.staticfiles", "deceptionfield"]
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

