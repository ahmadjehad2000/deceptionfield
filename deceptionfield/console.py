"""The console shell: the built single-page app's index.html, served at /app/ for every path under it."""
from django.conf import settings
from django.http import HttpResponse
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_GET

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
