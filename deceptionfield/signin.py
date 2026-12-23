"""The second step of signing in (mfa.py): /login/verify/ asks for the account's second factor, /login/enrol/ adds
the first one to an account that has none, and /login/passkey/ carries the passkey ceremonies of both pages."""
import json

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_http_methods, require_POST

from . import mfa, preferences


def next_url(request):
    """Where to go once the factor is given: the `next` asked for when it stays on this host, else the page the person starts on."""
    wanted = request.POST.get("next") or request.GET.get("next") or ""
    if wanted and url_has_allowed_host_and_scheme(wanted, allowed_hosts={request.get_host()},
                                                   require_https=request.is_secure()):
        if wanted != settings.LOGIN_REDIRECT_URL:  # Opening the console names no page of it.
            return wanted
    return preferences.home(request.user) if request.user.is_authenticated else settings.LOGIN_REDIRECT_URL


def _with_next(path, request):
    from urllib.parse import urlencode
    return path + "?" + urlencode({"next": next_url(request)})


def _page(request, template, status=200, **context):
    return render(request, template, {"title": context.pop("title", "Sign in"), "next": next_url(request), **context},
                  status=status)


@require_http_methods(["GET", "POST"])
def verify(request):
    user = request.user
    if not user.is_authenticated:
        return redirect(_with_next(settings.LOGIN_URL, request))
    if mfa.verified(request):
        return redirect(next_url(request))
    if not mfa.enrolled(user):
        return redirect(_with_next("/login/enrol/", request))
    error = ""
    if request.method == "POST":
        try:
            mfa.mark(request, mfa.verify_code(user, request.POST.get("code", "")))
            return redirect(next_url(request))
        except mfa.MfaError as refusal:
            error = str(refusal)
    has_passkey = user.mfa_devices.filter(kind="passkey").exists()
    has_app = user.mfa_devices.filter(kind="totp").exists()
    return _page(request, "mfa_verify.html", title="Second factor", error=error, has_passkey=has_passkey,
                 has_app=has_app, status=401 if error else 200)


@require_http_methods(["GET", "POST"])
def enrol(request):
    user = request.user
    if not user.is_authenticated:
        return redirect(_with_next(settings.LOGIN_URL, request))
    if mfa.enrolled(user):
        return redirect(_with_next("/login/verify/", request))
    error = ""
    if request.method == "POST":
        try:
            mfa.confirm_totp(request, user, request.POST.get("code", ""), request.POST.get("name", ""))
            codes = mfa.new_recovery_codes(user)
            mfa.mark(request, "totp")
            return _page(request, "mfa_codes.html", title="Recovery codes", codes=codes)
        except mfa.MfaError as refusal:
            error = str(refusal)
    app = mfa.begin_totp(request, user.get_username())
    return _page(request, "mfa_enrol.html", title="Add a second factor", error=error, app=app)


@require_POST
def passkey(request):
    """JSON: {"step": "options"|"finish", "purpose": "register"|"authenticate", "credential"?, "name"?}."""
    user = request.user
    if not user.is_authenticated:
        return JsonResponse({"detail": "Sign in first"}, status=401)
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"detail": "Not JSON"}, status=400)
    purpose, step = body.get("purpose"), body.get("step")
    # Registering here is only for an account with no factor yet; one that has a factor adds more in the console.
    if purpose == "register" and (mfa.enrolled(user) or mfa.verified(request)):
        return JsonResponse({"detail": "Add passkeys from your account page"}, status=403)
    if purpose not in ("register", "authenticate") or step not in ("options", "finish"):
        return JsonResponse({"detail": "Unknown request"}, status=400)
    if purpose == "authenticate" and mfa.verified(request):
        return JsonResponse({"next": next_url(request)})
    try:
        if step == "options":
            options = (mfa.registration_options(request, user) if purpose == "register"
                       else mfa.authentication_options(request, user))
            return JsonResponse({"options": options})
        if purpose == "register":
            mfa.add_passkey(request, user, body.get("credential"), str(body.get("name") or "Passkey"))
            codes = mfa.new_recovery_codes(user)
            mfa.mark(request, "passkey")
            return JsonResponse({"codes": codes, "next": next_url(request)})
        mfa.mark(request, mfa.verify_passkey(request, user, body.get("credential")))
        return JsonResponse({"next": next_url(request)})
    except mfa.MfaError as refusal:
        return JsonResponse({"detail": str(refusal)}, status=400)
