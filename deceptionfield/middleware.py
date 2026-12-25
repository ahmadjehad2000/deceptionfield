"""Middleware that applies console settings Django would otherwise read once at start (config.py)."""
import json
from urllib.parse import urlencode

from django.http import HttpResponseBadRequest, HttpResponseNotFound, JsonResponse
from django.shortcuts import redirect

from . import config


NUL = "\x00"
NUL_REFUSED = "Text cannot contain a NUL character"


class NulGuard:
    """On the API, the console and the sign-in pages, a NUL in a path or a query value answers 400 and one in a JSON
    body's text 422 (an invalid field), before any view: PostgreSQL text and JSON cannot hold one, so every lookup or
    write of such a value would otherwise end in a server error (API-384/385). Form fields refuse it themselves; the
    API also maps the database's refusal to 400 (api/__init__.py). Decoy, token and wire paths are left alone: they
    answer odd input as they answer anything else, and the wire checks its own contracts."""

    GUARDED = ("/api/", "/app", "/login", "/logout", "/organization/")

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not request.path.startswith(self.GUARDED):
            return self.get_response(request)
        if NUL in request.path or any(NUL in key or any(NUL in value for value in values)
                                      for key, values in request.GET.lists()):
            if request.path.startswith("/api/"):
                return JsonResponse({"detail": NUL_REFUSED}, status=400)
            return HttpResponseBadRequest(NUL_REFUSED, content_type="text/plain; charset=utf-8")
        if _nul_in_json(request):
            return JsonResponse({"detail": NUL_REFUSED}, status=422)
        response = self.get_response(request)
        if response.status_code == 405 and request.path.startswith("/api/") and \
                "json" not in response.get("Content-Type", ""):
            # Ninja answers a method no route has in plain text; the API answers JSON everywhere (API-662).
            answer = JsonResponse({"detail": "Method not allowed"}, status=405)
            if response.has_header("Allow"):
                answer["Allow"] = response["Allow"]
            return answer
        return response


def _nul_in_json(request):
    """A JSON body with a NUL in any string (key or value). Parsed only when its bytes hold an escaped NUL."""
    if request.method in ("GET", "HEAD", "OPTIONS") or "json" not in request.content_type:
        return False
    try:
        raw = request.body
    except Exception:  # Over the size limit: the view answers that.
        return False
    if b"\\u0000" not in raw.lower():
        return False
    try:
        value = json.loads(raw)
    except ValueError:
        return False  # Not JSON: the view answers that.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if NUL in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


class ConsoleNetworks:
    """`console.networks`: the console, the API and the sign-in pages exist only for the addresses listed. Everybody
    else gets the 404 of a page that is not there; the public paths (canary hits, agents) stay open to all. The address
    is the one the manager sees, or the one a trusted proxy names (canaryhttp._source)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from . import canaryhttp, public_urls
        networks = config.value("console.networks")
        if networks and not request.path.startswith(public_urls.PREFIXES) and \
                not config.within(canaryhttp.client_address(request), networks):
            return HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")
        return self.get_response(request)


class SettingsCookies:
    """Secure cookies (`secure_cookies`) and, with single sign-on set in the console, a Lax session cookie so the
    identity provider's redirect back carries it. Values pinned in manager.toml are already in settings.py."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not response.cookies:
            return response
        secure = config.value("secure_cookies") and not config.pinned("secure_cookies")
        sso = config.section_source("organization") == "console" and bool(config.section("organization"))
        for name, morsel in response.cookies.items():
            if secure:
                morsel["secure"] = True
            if sso and name == "sessionid":
                morsel["samesite"] = "Lax"
        return response


# Paths a signed-in session reaches before its second factor: signing in and out, and the public endpoints that
# never act on a session (canary hits, the sensor wire, agent downloads, single sign-on, MCP by bearer token).
# Every other path, the console and the API included, waits for the factor. tests/test_mfa.py holds this list.
MFA_OPEN = ("/login/", "/logout/", "/static/", "/organization/", "/agent/download/", "/wire/", "/mcp",
            "/c/", "/t/", "/w/", "/m/", "/l/", "/d/", "/a/", "/k/")
MFA_OPEN_API = ("/api/v1/setup", "/api/v1/branding")


class MfaGate:
    """A session signed in with a password reaches nothing else until it gives its second factor (mfa.py): the
    API answers 401 `mfa_required`, a page redirects to /login/verify/. A bearer token on the API is not a session
    and is checked by the API itself, which never falls back to the session when a token is refused."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        from . import devices, mfa
        path = request.path
        if path.startswith(MFA_OPEN) or path in MFA_OPEN_API or not request.user.is_authenticated:
            return self.get_response(request)
        if mfa.verified(request):
            devices.used(request)
            return self.get_response(request)
        if path.startswith("/api/"):
            if request.headers.get("Authorization", "").startswith("Bearer "):
                return self.get_response(request)
            return JsonResponse({"detail": "A second factor is required", "code": "mfa_required"}, status=401)
        return redirect("/login/verify/?" + urlencode({"next": request.get_full_path()}))
