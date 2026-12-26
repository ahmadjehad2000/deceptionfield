"""Second factors in the console (mfa.py): each person manages their own under /me/mfa (changes need a session);
an MSSP admin lists the organization's people and resets one's factors (anyone else gets 404)."""
from datetime import datetime
from typing import Any

from django.contrib.auth import get_user_model
from django.db.models import Count, Q
from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field

from .. import access, approvals, canaryhttp, mfa, passwords, throttle
from ..models import ClientMembership, Membership, OrgMembership
from .auth import SessionAuth

router = Router(tags=["account"])
TEXT = r"^[^\x00-\x1f\x7f]*$"


class FactorOut(Schema):
    id: int
    kind: str
    name: str
    created: datetime
    last_used: datetime | None


class FactorsOut(Schema):
    factors: list[FactorOut]
    recovery_left: int
    session: str | None  # How this session gave its second factor (sso: the identity provider); None for a token.
    password: bool  # Whether the account has a password here to change.


class AppOut(Schema):
    secret: str
    uri: str
    qr: str


class AppConfirm(Schema):
    code: str = Field(min_length=6, max_length=12, pattern=TEXT)
    name: str = Field(default="", max_length=80, pattern=TEXT)


class PasskeyIn(Schema):
    credential: dict[str, Any]
    name: str = Field(default="", max_length=80, pattern=TEXT)


class PasswordIn(Schema):
    current: str = Field(min_length=1, max_length=128)
    new: str = Field(min_length=1, max_length=256)  # passwords.check says what is wrong with it, in words.


class StepUpIn(Schema):
    """A code from an authenticator app or a recovery code, or a passkey's navigator.credentials.get() answer."""
    code: str | None = Field(default=None, min_length=6, max_length=12, pattern=TEXT)
    credential: dict[str, Any] | None = None


class StepUpOut(Schema):
    until: float  # Epoch seconds: install settings can change until then.


class CodesOut(Schema):
    codes: list[str]


class PersonOut(Schema):
    username: str
    org_role: str | None
    clients: int
    factors: int
    passkeys: int
    last_login: datetime | None
    active: bool


def _present(request):
    """Before a change of the account's factors: a session somebody copied must not give itself one, so this needs a
    second factor given in the last 15 minutes (403 `step_up_required`). Who has none yet has nothing to give, and adds
    the first one without."""
    if mfa.enrolled(request.auth):
        mfa.require_recent(request)


def _refused(error):
    raise HttpError(400, str(error))


@router.get("/me/mfa", response=FactorsOut)
def my_factors(request):
    return {"factors": mfa.factors(request.auth), "recovery_left": mfa.recovery_left(request.auth),
            "session": request.session.get(mfa.SESSION_KEY), "password": request.auth.has_usable_password()}


@router.post("/me/password", response={204: None}, auth=[SessionAuth()])
def change_password(request, body: PasswordIn):
    """Change your own password. Needs the current one and a second factor given in the last 15 minutes (403
    `step_up_required`). Your other sessions end; API tokens stay. Audited (`user.password`)."""
    mfa.require_recent(request)
    try:
        passwords.change(request, body.current, body.new, canaryhttp.client_address(request) or "unknown")
    except passwords.Refused as error:
        raise HttpError(429 if str(error) == throttle.REFUSED else 400, str(error)) from None
    return Status(204, None)


@router.post("/me/mfa/app", response=AppOut, auth=[SessionAuth()])
def begin_app(request):
    """A new authenticator app secret and its QR code; confirmed by its first code. Needs a second factor given in the
    last 15 minutes (403 `step_up_required`), except for the first one, as every change of factors here."""
    _present(request)
    return mfa.begin_totp(request, request.auth.get_username())


@router.post("/me/mfa/app/confirm", response={201: FactorOut}, auth=[SessionAuth()])
def confirm_app(request, body: AppConfirm):
    _present(request)
    try:
        device = mfa.confirm_totp(request, request.auth, body.code, body.name)
    except mfa.MfaError as error:
        _refused(error)
    return Status(201, mfa.factor(device))


@router.post("/me/mfa/passkey/options", auth=[SessionAuth()])
def passkey_options(request):
    """The options for navigator.credentials.create(), for a further passkey."""
    _present(request)
    return mfa.registration_options(request, request.auth)


@router.post("/me/mfa/passkey", response={201: FactorOut}, auth=[SessionAuth()])
def add_passkey(request, body: PasskeyIn):
    _present(request)
    try:
        device = mfa.add_passkey(request, request.auth, body.credential, body.name)
    except mfa.MfaError as error:
        _refused(error)
    return Status(201, mfa.factor(device))


@router.post("/me/mfa/recovery-codes", response=CodesOut, auth=[SessionAuth()])
def new_codes(request):
    """Ten new recovery codes, shown once; the old ones stop working. Needs a second factor given in the last 15 minutes
    (403 `step_up_required`): each code is one."""
    mfa.require_recent(request)
    return {"codes": mfa.new_recovery_codes(request.auth)}


def _local_session(request):
    if request.session.get(mfa.SESSION_KEY) == "sso":
        raise HttpError(400, "Sign out and sign in again through your identity provider: it asks for your second factor")


@router.post("/me/mfa/step-up/options", auth=[SessionAuth()])
def step_up_options(request):
    """The options for navigator.credentials.get(), to confirm a step-up with a passkey."""
    _local_session(request)
    try:
        return mfa.authentication_options(request, request.auth)
    except mfa.MfaError as error:
        _refused(error)


@router.post("/me/mfa/step-up", response=StepUpOut, auth=[SessionAuth()])
def step_up(request, body: StepUpIn):
    """Give the second factor again, so this session can change install settings for the next 15 minutes. Wrong
    codes count toward the same lockout as at sign-in. Audited (`mfa.step-up`)."""
    _local_session(request)
    try:
        if body.credential is not None:
            how = mfa.verify_passkey(request, request.auth, body.credential)
        elif body.code:
            how = mfa.verify_code(request.auth, body.code)
        else:
            raise mfa.MfaError("Enter a code from your authenticator app, a recovery code, or use a passkey.")
    except mfa.MfaError as error:
        _refused(error)
    mfa.step_up(request, how)
    return {"until": request.session[mfa.VERIFIED_AT] + mfa.STEP_UP}


# After the fixed /me/mfa/... paths, which its pattern would otherwise take.
@router.delete("/me/mfa/{factor_id}", response={204: None}, auth=[SessionAuth()])
def remove_factor(request, factor_id: int):
    mfa.require_recent(request)
    try:
        mfa.remove(request.auth, factor_id)
    except LookupError:
        raise Http404 from None
    except mfa.MfaError as error:
        _refused(error)
    return Status(204, None)


def _admin(request):
    if not access.is_org_admin(request.auth):
        raise Http404


def _runs_the_install(user):
    """Whether `user` has the MSSP admin role, also while the account is off: access.is_org_admin says no then, and what
    is done to a sleeping admin account counts once it is turned back on."""
    return OrgMembership.objects.filter(user=user, role="mssp_admin").exists()


@router.get("/users", response=list[PersonOut])
def people(request):
    """Everyone with a role in the organization, its clients or sites, with how many second factors each has."""
    _admin(request)
    users = get_user_model().objects.filter(
        Q(pk__in=OrgMembership.objects.values("user")) | Q(pk__in=ClientMembership.objects.values("user"))
        | Q(pk__in=Membership.objects.values("user"))).annotate(
        n_factors=Count("mfa_devices", distinct=True),
        n_passkeys=Count("mfa_devices", filter=Q(mfa_devices__kind="passkey"), distinct=True)).order_by("username")
    roles = dict(OrgMembership.objects.values_list("user_id", "role"))
    return [{"username": u.get_username(), "org_role": roles.get(u.pk), "clients": len(access.client_roles(u)),
             "factors": u.n_factors, "passkeys": u.n_passkeys, "last_login": u.last_login, "active": u.is_active}
            for u in users]


@router.post("/users/{username}/mfa/reset", response={204: None}, auth=[SessionAuth()])
def reset_factors(request, username: str):
    """Clear a person's second factors and recovery codes and end their sessions; their next sign-in enrols a new
    one. Not for your own account: another MSSP admin, or `deceptionfield mfa-reset` on the host, does that. Needs a
    second factor given in the last 15 minutes (403 `step_up_required`)."""
    _admin(request)
    mfa.require_recent(request)
    user = get_user_model().objects.filter(username=username).first()
    if user is None:
        raise Http404
    if user.pk == request.auth.pk:
        raise HttpError(400, "Another MSSP admin resets your own second factor")
    if _runs_the_install(user):
        approvals.need(request.auth, "mfa-reset", user.get_username(), f"Clear the second factor of the MSSP admin {user.get_username()}")
    mfa.reset(request.auth, user)
    return Status(204, None)


def _set_active(request, username, active):
    """Turn an account off or back on (API-661). Off, it cannot sign in, its sessions end and its API tokens stop
    working (every check reads `is_active`); its roles stay, so turning it back on restores them. Audited as
    `user.deactivate` or `user.activate`; no change, no audit. Not your own account. For an MSSP admin's account it needs
    a second factor given in the last 15 minutes, and a second admin while that is on: one stolen session must not leave
    nobody to stop it."""
    from .. import audit
    _admin(request)
    user = get_user_model().objects.filter(username=username).first()
    if user is None:
        raise Http404
    if user.pk == request.auth.pk:
        raise HttpError(400, "Another MSSP admin turns your own account off or on")
    if user.is_active != active and _runs_the_install(user):
        mfa.require_recent(request)
        name = user.get_username()
        approvals.need(request.auth, "activate" if active else "deactivate", name,
                       f"Turn the MSSP admin account {name} {'back on' if active else 'off'}")
    if user.is_active != active:
        user.is_active = active
        user.save(update_fields=["is_active"])
        audit.record(request.auth.get_username(), "user.activate" if active else "user.deactivate", client=None,
                     target_type="user", target_id=user.get_username(), detail={})
    if not active:
        mfa.end_sessions(user)
    return Status(204, None)


@router.post("/users/{username}/deactivate", response={204: None}, auth=[SessionAuth()])
def deactivate(request, username: str):
    return _set_active(request, username, False)


@router.post("/users/{username}/activate", response={204: None}, auth=[SessionAuth()])
def activate(request, username: str):
    return _set_active(request, username, True)
