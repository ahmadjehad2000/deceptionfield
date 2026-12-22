"""Changing a local account's password: a person their own in the console (POST /me/password), or anyone's on the host
(`deceptionfield passwd`). Either ends the account's sessions; the second factor stays (`mfa-reset` clears it)."""
from django.contrib.auth import update_session_auth_hash
from django.db import transaction

from . import audit, mfa, throttle

LENGTH = (12, 128)  # Everywhere a password is chosen: the setup, an invitation, the command line, here.
RULE = "Use a password of 12 to 128 characters, with no control characters"
WRONG = "The current password is not right"
SINGLE_SIGN_ON = "You sign in through your organization: change your password at its identity provider"


class Refused(ValueError):
    """Why a password was not changed, in words safe to show the person changing it."""


def check(password: str, username: str = "", current: str | None = None) -> None:
    """ValueError unless `password` may be used by `username`."""
    if not LENGTH[0] <= len(password) <= LENGTH[1] or any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise Refused(RULE)
    if username and password.casefold() == username.casefold():
        raise Refused("Use a password that is not the user name")
    if current is not None and password == current:
        raise Refused("That is the password you have now")


def change(request, current: str, new: str, address: str) -> None:
    """The signed-in person's own password. Wrong current passwords count toward the sign-in lockout of this name and
    address, so a session left open is no place to guess from. Every other session of the account ends; this one goes
    on under a new key."""
    user = request.user
    if not user.has_usable_password():
        raise Refused(SINGLE_SIGN_ON)
    name = user.get_username()
    if throttle.locked(name, address):
        raise Refused(throttle.REFUSED)
    if not user.check_password(current):
        throttle.failed(name, address)
        raise Refused(WRONG)
    check(new, name, current)
    with transaction.atomic():
        user.set_password(new)
        user.save(update_fields=["password"])
        update_session_auth_hash(request, user)
        request.session.save()
        ended = mfa.end_sessions(user, keep=request.session.session_key)
        audit.record(name, "user.password", client=None, target_type="user", target_id=name,
                     detail={"how": "own", "sessions_ended": ended})
    throttle.passed(name, address)


def reset(actor: str, user, new: str) -> int:
    """`user`'s password set on the host; how many sessions it ended."""
    check(new, user.get_username())
    with transaction.atomic():
        user.set_password(new)
        user.save(update_fields=["password"])
        ended = mfa.end_sessions(user)
        audit.record(actor, "user.password", client=None, target_type="user", target_id=user.get_username(),
                     detail={"how": "host", "sessions_ended": ended})
    return ended
