"""The console shell: the built single-page app's index.html, served at /app/ for every path under it."""
from django.conf import settings
from django.contrib.auth.views import LoginView
from django.http import HttpResponse
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_GET

from . import firstrun
from .models import Organization
from . import config

# Everything the built app loads comes from this origin; styles allow inline for React style attributes.
CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
UNBUILT = "The console is not built. Run `npm run build` in the console directory, then reload.\n"


@require_GET
@ensure_csrf_cookie
def shell(request, path=""):
    """`path` is ignored: it belongs to the client-side router and never reaches the filesystem."""
    try:
        page = (settings.CONSOLE_DIR / "index.html").read_bytes()
    except OSError:
        response = HttpResponse(UNBUILT, status=503, content_type="text/plain; charset=utf-8")
        response["Cache-Control"] = "no-store"
        return response
    response = HttpResponse(page, content_type="text/html; charset=utf-8")
    response["Cache-Control"] = "no-cache"
    response["Content-Security-Policy"] = CSP
    return response


class SignIn(LoginView):
    """The sign-in page. It carries the organization's display name, and on an installation that has no
    administrator yet it points at the setup wizard, since nobody can sign in there."""
    template_name = "login.html"

    def get_context_data(self, **kwargs):
        organization = Organization.objects.filter(pk="default").first()  # A plain read: no row is created.
        branding = (organization.branding if organization else None) or {}
        return super().get_context_data(**kwargs) | {
            "org_enabled": bool(config.section("organization")),
            "setup_pending": not firstrun.admin_created(),
            "display_name": branding.get("display_name") or "",
        }
