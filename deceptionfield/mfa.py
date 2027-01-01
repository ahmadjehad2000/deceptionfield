"""The second factor every local account signs in with: an authenticator app (TOTP, RFC 6238) or a passkey
(WebAuthn), plus ten single-use recovery codes. Single sign-on accounts are exempt (their identity provider asks
for its own); API and MCP tokens are unaffected (they are already scoped credentials).

A password sign-in starts a session that is gated (middleware.MfaGate) until the session is marked here with
how the second factor was given. An account with no factor yet is sent to enrol before anything else opens."""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import timedelta
from urllib.parse import quote, urlsplit

from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from . import audit, config
from .models import MfaDevice, MfaState, Organization, RecoveryCode

SESSION_KEY = "mfa"  # How this session gave its second factor: totp, passkey, recovery, sso or setup.
VERIFIED_AT = "mfa_at"  # When (epoch seconds) this session last gave its second factor: at sign-in or a step-up.
STEP_UP = 900  # What gives lasting access or decides where data goes needs a second factor this recent (require_recent).
PENDING_TOTP = "mfa_totp"  # An authenticator app secret being enrolled, until its first code confirms it.
CHALLENGE = "mfa_challenge"  # A passkey ceremony's challenge: {"value", "purpose", "at"}.
STEP = 30
DIGITS = 6
WINDOW = 1  # One step either side: a phone's clock may be 30 s off.
CODES = 10
MAX_FAILURES = 10
LOCKOUT = timedelta(minutes=15)
CHALLENGE_LIFETIME = 300
PENDING_LIFETIME = 900


class MfaError(ValueError):
    """A refusal whose message is safe to show the person signing in."""


class StepUpRequired(Exception):
    """The change needs a console session whose second factor was given within STEP_UP seconds (API: 403
    `step_up_required`; the console asks for a code and retries)."""


def require_recent(request):
    if not recent(request):
        raise StepUpRequired


def _cipher():
    from .services import capture_cipher
    return capture_cipher()


# --- Sessions ---------------------------------------------------------------------------------------------------

def verified(request):
    return bool(request.session.get(SESSION_KEY))


def mark(request, how):
    """The session has given its second factor. Its key rotates, so a key seen before the factor is worth nothing."""
    request.session.cycle_key()
    request.session[SESSION_KEY] = how
    request.session[VERIFIED_AT] = time.time()
    for key in (PENDING_TOTP, CHALLENGE):
        request.session.pop(key, None)
    from . import devices
    devices.signed_in(request, how)


def recent(request, seconds=STEP_UP):
    """This session gave its second factor within `seconds`. A token is never recent: it is not a person present."""
    if getattr(request, "token_scope", None) is not None or not verified(request):
        return False
    at = request.session.get(VERIFIED_AT)
    return isinstance(at, (int, float)) and 0 <= time.time() - at <= seconds


def step_up(request, how):
    """The session, already signed in, gave its second factor again: it is recent for another STEP_UP seconds."""
    request.session[VERIFIED_AT] = time.time()
    request.session.pop(CHALLENGE, None)
    audit.record(request.user.get_username(), "mfa.step-up", client=None, target_type="user",
                 target_id=request.user.get_username(), detail={"how": how})


def enrolled(user):
    return MfaDevice.objects.filter(user=user).exists()


def end_sessions(user, keep=None):
    """Delete every stored session of `user` but `keep` (a session key)."""
    from . import devices
    from .models import SignIn
    ended = 0
    for row in Session.objects.filter(expire_date__gt=timezone.now()).iterator():
        data = row.get_decoded()
        if row.session_key != keep and str(data.get("_auth_user_id")) == str(user.pk):
            row.delete()
            SignIn.objects.filter(user=user, pk=data.get(devices.SESSION_KEY) or 0).delete()
            ended += 1
    return ended


# --- Authenticator apps (TOTP) ----------------------------------------------------------------------------------

def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret):
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def totp(secret, counter, digits=DIGITS):
    """RFC 4226 HOTP over the time-step counter, HMAC-SHA1 as every authenticator app uses."""
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def match_totp(secret, code, last_step=0, now=None):
    """The time step `code` is valid for, within the window and newer than `last_step`; else None."""
    code = "".join(ch for ch in str(code) if not ch.isspace())
    if len(code) != DIGITS or not code.isdigit():
        return None
    current = int((time.time() if now is None else now) // STEP)
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step > last_step and hmac.compare_digest(totp(secret, step), code):
            return step
    return None


def issuer():
    organization = Organization.objects.filter(pk="default").first()
    return ((organization.branding or {}).get("display_name") if organization else "") or "deceptionfield"


def provisioning(secret, username):
    """The otpauth URI an authenticator app reads, and the same as a QR code (an SVG data URI)."""
    import segno
    name = issuer()
    uri = (f"otpauth://totp/{quote(name)}:{quote(username)}?secret={secret}&issuer={quote(name)}"
           f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")
    qr = segno.make(uri, error="m").svg_data_uri(scale=5, border=4, dark="#111111", light="#ffffff")
    return {"secret": secret, "uri": uri, "qr": qr}


def begin_totp(request, username):
    """A new secret for this session to enrol (the same one while it is pending), with its QR code."""
    pending = request.session.get(PENDING_TOTP)
    if not pending or pending.get("at", 0) < time.time() - PENDING_LIFETIME:
        pending = {"secret": new_secret(), "at": int(time.time())}
        request.session[PENDING_TOTP] = pending
    return provisioning(pending["secret"], username)


def confirm_totp(request, user, code, name="Authenticator app"):
    """Enrol the pending secret once `code` from it matches. Returns the device."""
    pending = request.session.get(PENDING_TOTP)
    if not pending or pending.get("at", 0) < time.time() - PENDING_LIFETIME:
        raise MfaError("Start again: the code to scan has expired.")
    step = match_totp(pending["secret"], code)
    if step is None:
        raise MfaError("That code does not match. Check the time on your phone and enter the newest code.")
    request.session.pop(PENDING_TOTP, None)
    return add_totp(user, pending["secret"], step, name)


def add_totp(user, secret, step, name):
    device = MfaDevice.objects.create(user=user, kind="totp", name=(name or "Authenticator app")[:80],
                                      secret_enc=_cipher().encrypt(secret.encode()).decode(), last_step=step,
                                      last_used=timezone.now())
    audit.record(user.get_username(), "mfa.add", client=None, target_type="user", target_id=user.get_username(),
                 detail={"kind": "totp", "name": device.name})
    return device


# --- Recovery codes ---------------------------------------------------------------------------------------------

def _code_digest(code):
    return hashlib.sha256("".join(code.lower().split()).replace("-", "").encode()).hexdigest()


def new_recovery_codes(user):
    """Replace the account's recovery codes with ten new ones, returned once and never stored in clear."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = ["".join(secrets.choice(alphabet) for _ in range(10)) for _ in range(CODES)]
    codes = [f"{c[:5]}-{c[5:]}" for c in codes]
    with transaction.atomic():
        RecoveryCode.objects.filter(user=user).delete()
        RecoveryCode.objects.bulk_create(RecoveryCode(user=user, digest=_code_digest(c)) for c in codes)
        audit.record(user.get_username(), "mfa.recovery-codes", client=None, target_type="user",
                     target_id=user.get_username())
    return codes


def recovery_left(user):
    return RecoveryCode.objects.filter(user=user, used__isnull=True).count()


# --- Verification and lockout -----------------------------------------------------------------------------------

def _state(user):
    return MfaState.objects.select_for_update().get_or_create(user=user)[0]


def locked(user):
    state = MfaState.objects.filter(user=user).first()
    return bool(state and state.locked_until and state.locked_until > timezone.now())


def _failed(user):
    with transaction.atomic():
        state = _state(user)
        state.failures += 1
        if state.failures >= MAX_FAILURES:
            state.failures = 0
            state.locked_until = timezone.now() + LOCKOUT
            audit.record(user.get_username(), "mfa.lockout", client=None, target_type="user",
                         target_id=user.get_username(), detail={"minutes": int(LOCKOUT.total_seconds() // 60)})
        state.save()


def _passed(user):
    MfaState.objects.filter(user=user).update(failures=0, locked_until=None)


def _refuse_if_locked(user):
    if locked(user):
        raise MfaError("Too many wrong codes. Wait 15 minutes, or ask an administrator to reset your second factor.")


def verify_code(user, code):
    """Check a code from an authenticator app or a recovery code. Returns how ("totp" or "recovery")."""
    _refuse_if_locked(user)
    with transaction.atomic():
        for device in MfaDevice.objects.select_for_update().filter(user=user, kind="totp"):
            secret = _cipher().decrypt(device.secret_enc.encode()).decode()
            step = match_totp(secret, code, device.last_step)
            if step is not None:
                device.last_step, device.last_used = step, timezone.now()
                device.save(update_fields=["last_step", "last_used"])
                _passed(user)
                return "totp"
        row = RecoveryCode.objects.select_for_update().filter(user=user, used__isnull=True,
                                                               digest=_code_digest(str(code))).first()
        if row is not None:
            row.used = timezone.now()
            row.save(update_fields=["used"])
            audit.record(user.get_username(), "mfa.recovery-used", client=None, target_type="user",
                         target_id=user.get_username(), detail={"left": recovery_left(user)})
            _passed(user)
            return "recovery"
    _failed(user)
    raise MfaError("That code does not match.")


# --- Passkeys (WebAuthn) ----------------------------------------------------------------------------------------

def relying_party(request):
    """The relying party id (the host the browser is on) and the origins a ceremony may come from."""
    host = request.get_host()
    rp_id = urlsplit("//" + host).hostname or host
    origins = {f"{request.scheme}://{host}"}
    public = config.value("public_url")
    if public:
        parts = urlsplit(public)
        if parts.hostname == rp_id:
            origins.add(f"{parts.scheme}://{parts.netloc}")
    return rp_id, sorted(origins)


def _challenge(request, purpose, value):
    request.session[CHALLENGE] = {"value": base64.urlsafe_b64encode(value).decode(), "purpose": purpose,
                                  "at": int(time.time())}


def _take_challenge(request, purpose):
    held = request.session.pop(CHALLENGE, None)
    if not held or held.get("purpose") != purpose or held.get("at", 0) < time.time() - CHALLENGE_LIFETIME:
        raise MfaError("The passkey request expired. Try again.")
    return base64.urlsafe_b64decode(held["value"])


def _descriptors(user):
    from webauthn.helpers import base64url_to_bytes
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(d.credential_id))
            for d in MfaDevice.objects.filter(user=user, kind="passkey")]


def registration_options(request, user):
    """The options for navigator.credentials.create(), as a JSON-ready dict."""
    from webauthn import generate_registration_options
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.cose import COSEAlgorithmIdentifier as Key
    from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, ResidentKeyRequirement,
                                          UserVerificationRequirement)
    rp_id, _ = relying_party(request)
    options = generate_registration_options(
        rp_id=rp_id, rp_name=issuer(), user_name=user.get_username(),
        user_id=hashlib.sha256(f"deceptionfield-user:{user.pk}".encode()).digest(),
        exclude_credentials=_descriptors(user),
        # Not the library's own list, which grows: a passkey of a kind that the release before does not know would lock
        # its owner out of a manager that was put back to it.
        supported_pub_key_algs=[Key.EDDSA, Key.ECDSA_SHA_256, Key.RSASSA_PKCS1_v1_5_SHA_256],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED, user_verification=UserVerificationRequirement.PREFERRED))
    _challenge(request, "register", options.challenge)
    return options_to_json_dict(options)


def add_passkey(request, user, credential, name="Passkey"):
    """Verify a navigator.credentials.create() answer and keep the passkey. Returns the device."""
    from webauthn import verify_registration_response
    from webauthn.helpers import bytes_to_base64url
    from webauthn.helpers.exceptions import InvalidRegistrationResponse
    challenge = _take_challenge(request, "register")
    rp_id, origins = relying_party(request)
    try:
        result = verify_registration_response(credential=_as_json(credential), expected_challenge=challenge,
                                              expected_rp_id=rp_id, expected_origin=origins)
    except (InvalidRegistrationResponse, ValueError, KeyError, TypeError) as error:
        raise MfaError("The passkey could not be verified.") from error
    credential_id = bytes_to_base64url(result.credential_id)
    if MfaDevice.objects.filter(credential_id=credential_id).exists():
        raise MfaError("That passkey is already registered.")
    device = MfaDevice.objects.create(user=user, kind="passkey", name=(name or "Passkey")[:80],
                                      credential_id=credential_id, public_key=result.credential_public_key,
                                      sign_count=result.sign_count, last_used=timezone.now())
    audit.record(user.get_username(), "mfa.add", client=None, target_type="user", target_id=user.get_username(),
                 detail={"kind": "passkey", "name": device.name})
    return device


def authentication_options(request, user):
    from webauthn import generate_authentication_options
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.structs import UserVerificationRequirement
    allowed = _descriptors(user)
    if not allowed:
        raise MfaError("This account has no passkey.")
    rp_id, _ = relying_party(request)
    options = generate_authentication_options(rp_id=rp_id, allow_credentials=allowed,
                                              user_verification=UserVerificationRequirement.PREFERRED)
    _challenge(request, "authenticate", options.challenge)
    return options_to_json_dict(options)


def verify_passkey(request, user, credential):
    """Verify a navigator.credentials.get() answer from one of the account's passkeys. Returns "passkey"."""
    from webauthn import verify_authentication_response
    from webauthn.helpers.exceptions import InvalidAuthenticationResponse
    _refuse_if_locked(user)
    challenge = _take_challenge(request, "authenticate")
    body = _as_json(credential)
    credential_id = (json.loads(body).get("id") or "") if body else ""
    rp_id, origins = relying_party(request)
    with transaction.atomic():
        device = MfaDevice.objects.select_for_update().filter(user=user, kind="passkey",
                                                              credential_id=credential_id).first()
        if device is not None:
            try:
                result = verify_authentication_response(
                    credential=body, expected_challenge=challenge, expected_rp_id=rp_id, expected_origin=origins,
                    credential_public_key=bytes(device.public_key), credential_current_sign_count=device.sign_count)
            except (InvalidAuthenticationResponse, ValueError, KeyError, TypeError):
                result = None
            if result is not None:
                device.sign_count, device.last_used = result.new_sign_count, timezone.now()
                device.save(update_fields=["sign_count", "last_used"])
                _passed(user)
                return "passkey"
    _failed(user)
    raise MfaError("The passkey could not be verified.")


def _as_json(credential):
    if isinstance(credential, (dict, list)):
        return json.dumps(credential)
    if isinstance(credential, str):
        return credential
    raise MfaError("The passkey answer is not valid.")


# --- Managing factors -------------------------------------------------------------------------------------------

def factor(device):
    return {"id": device.pk, "kind": device.kind, "name": device.name, "created": device.created,
            "last_used": device.last_used}


def factors(user):
    return [factor(d) for d in MfaDevice.objects.filter(user=user).order_by("created", "pk")]


def remove(user, device_id):
    """Remove one of the account's factors; the last one stays (every local account keeps a second factor)."""
    with transaction.atomic():
        devices = list(MfaDevice.objects.select_for_update().filter(user=user))
        device = next((d for d in devices if d.pk == device_id), None)
        if device is None:
            raise LookupError(device_id)
        if len(devices) == 1:
            raise MfaError("Add another second factor before removing your last one.")
        device.delete()
        audit.record(user.get_username(), "mfa.remove", client=None, target_type="user",
                     target_id=user.get_username(), detail={"kind": device.kind, "name": device.name})


def reset(actor, user):
    """An MSSP admin clears an account's factors and recovery codes and ends its sessions: its next password
    sign-in enrols a new factor. For a lost phone or key."""
    with transaction.atomic():
        removed = MfaDevice.objects.filter(user=user).delete()[0]
        RecoveryCode.objects.filter(user=user).delete()
        MfaState.objects.filter(user=user).delete()
        from .tenancy import _label
        audit.record(_label(actor), "mfa.reset", client=None, target_type="user",
                     target_id=user.get_username(), detail={"factors": removed})
    end_sessions(user)
