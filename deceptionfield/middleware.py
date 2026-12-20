"""Middleware that applies console settings Django would otherwise read once at start (config.py)."""
from urllib.parse import urlencode

from django.http import JsonResponse
from django.shortcuts import redirect

from . import config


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
        from . import mfa
        path = request.path
        if (path.startswith(MFA_OPEN) or path in MFA_OPEN_API
                or not request.user.is_authenticated or mfa.verified(request)):
            return self.get_response(request)
        if path.startswith("/api/"):
            if request.headers.get("Authorization", "").startswith("Bearer "):
                return self.get_response(request)
            return JsonResponse({"detail": "A second factor is required", "code": "mfa_required"}, status=401)
        return redirect("/login/verify/?" + urlencode({"next": request.get_full_path()}))
