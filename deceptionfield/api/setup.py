"""First-run setup routes. Status and administrator creation are unauthenticated; both POSTs close for good."""
from functools import wraps
from typing import Literal

from django.contrib.auth import login
from django.http import JsonResponse
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from ninja.decorators import decorate_view
from pydantic import Field

from .. import firstrun, mfa, tenancy
from .common import service_errors

router = Router(tags=["setup"])
# Rejects NUL and other control characters; pydantic already refuses lone surrogates under a pattern.
TEXT = r"^[^\x00-\x1f\x7f]*$"
MFA_REFUSED = "The authenticator app code does not match"


class SetupStatus(Schema):
    complete: bool
    admin_created: bool


class AdminIn(Schema):
    code: str
    username: str = Field(min_length=1, max_length=150, pattern=TEXT)
    password: str = Field(min_length=12, max_length=128, pattern=TEXT)
    mfa_code: str = Field(min_length=6, max_length=12, pattern=TEXT)  # From the authenticator app (/setup/admin/app).
    mode: Literal["single", "mssp"] | None = None  # How the install is used, chosen on the same page.


class AdminOut(Schema):
    username: str
    codes: list[str]  # The administrator's recovery codes, shown once.


class AppIn(Schema):
    username: str = Field(min_length=1, max_length=150, pattern=TEXT)


class AppOut(Schema):
    secret: str
    uri: str
    qr: str


def _until_complete(view):
    """404 once setup is complete, before authentication and body validation can answer otherwise."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if firstrun.is_complete():
            return JsonResponse({"detail": "Not found"}, status=404)
        return view(request, *args, **kwargs)
    return wrapper


@router.get("/setup", response=SetupStatus, auth=None)
def status(request):
    return {"complete": firstrun.is_complete(), "admin_created": firstrun.admin_created()}


@router.post("/setup/admin/app", response=AppOut, auth=None)
@decorate_view(_until_complete)
def admin_app(request, body: AppIn):
    """The first administrator's authenticator app secret and QR code, held in this browser's session until
    /setup/admin confirms it with a code. 404 once an administrator exists."""
    if firstrun.admin_created():
        return JsonResponse({"detail": "Not found"}, status=404)
    return mfa.begin_totp(request, body.username)


@router.post("/setup/admin", response={201: AdminOut}, auth=None)  # No CSRF: the code is the secret.
@decorate_view(_until_complete)
def create_admin(request, body: AdminIn):
    """Create the first administrator with the authenticator app begun on /setup/admin/app: the app's code must
    match before anything is created. The session is signed in with its second factor given."""
    pending = request.session.get(mfa.PENDING_TOTP) or {}
    step = mfa.match_totp(pending["secret"], body.mfa_code) if pending.get("secret") else None
    if step is None:
        raise HttpError(400, MFA_REFUSED)
    with service_errors():
        user = firstrun.create_admin(body.code, body.username, body.password)
    mfa.add_totp(user, pending["secret"], step, "Authenticator app")
    if body.mode:
        tenancy.set_mode(user, body.mode)
    codes = mfa.new_recovery_codes(user)
    login(request, user)
    mfa.mark(request, "totp")
    return Status(201, {"username": user.get_username(), "codes": codes})


@router.post("/setup/complete", response=SetupStatus)
@decorate_view(_until_complete)
def complete(request):
    with service_errors():
        firstrun.complete(request.auth)
    return {"complete": True, "admin_created": True}
