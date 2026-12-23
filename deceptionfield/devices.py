"""Where a person is signed in: what their sessions are known by, and ending one or all the others.

A session is named to its owner by a digest of its key, never the key. Its browser, address and last use stand in a
row of their own (SignIn), so noting that a session was used never rewrites the session."""
import hashlib
import threading
import time
from datetime import timedelta

from django.contrib.sessions.models import Session
from django.utils import timezone

from . import audit

SESSION_KEY = "sign_in"
SEEN_EVERY = 600
KEPT = timedelta(days=30)  # Longer than any session lives after its last use.
_seen: dict[int, float] = {}
_lock = threading.Lock()


def signed_in(request, how: str) -> None:
    """The session has given its second factor (mfa.mark): note what it was given from."""
    from .canaryhttp import client_address
    from .models import SignIn
    if not getattr(request.user, "is_authenticated", False):
        return
    agent = "".join(c for c in request.META.get("HTTP_USER_AGENT", "") if c.isprintable())[:300]
    row = SignIn.objects.create(user=request.user, how=how[:10], agent=agent, address=(client_address(request) or "")[:45])
    request.session[SESSION_KEY] = row.pk


def used(request) -> None:
    """A request of a signed-in session; written at most once in SEEN_EVERY seconds from this process."""
    from .models import SignIn
    pk = request.session.get(SESSION_KEY)
    if not isinstance(pk, int):
        return
    now = time.monotonic()
    with _lock:
        if now - _seen.get(pk, -SEEN_EVERY) < SEEN_EVERY:
            return
        if len(_seen) > 10000:
            _seen.clear()
        _seen[pk] = now
    SignIn.objects.filter(pk=pk).update(seen=timezone.now())


def forget(request) -> None:
    """Signing out: the row goes with the session (the signal in apps.py)."""
    from .models import SignIn
    pk = getattr(request, "session", {}).get(SESSION_KEY) if request is not None else None
    if isinstance(pk, int):
        SignIn.objects.filter(pk=pk).delete()


def public_id(session_key: str) -> str:
    return hashlib.sha256(session_key.encode()).hexdigest()[:32]


def _own(user):
    """(session row, its data) of every live session of `user`."""
    for row in Session.objects.filter(expire_date__gt=timezone.now()).iterator():
        data = row.get_decoded()
        if str(data.get("_auth_user_id")) == str(user.pk):
            yield row, data


def mine(user, current: str | None) -> list[dict]:
    """The person's sessions, this one first, then the latest used. One that has not given its second factor can do
    nothing, but it is listed: somebody has the password."""
    from .mfa import SESSION_KEY as VERIFIED
    from .models import SignIn
    rows = {r.pk: r for r in SignIn.objects.filter(user=user)}
    found = []
    for session, data in _own(user):
        row = rows.get(data.get(SESSION_KEY))
        found.append({"id": public_id(session.session_key), "current": session.session_key == current,
                      "complete": bool(data.get(VERIFIED)), "agent": row.agent if row else "", "address": row.address if row else "",
                      "since": row.created if row else None, "seen": row.seen if row else None})
    return sorted(found, key=lambda s: (not s["current"], -(s["seen"].timestamp() if s["seen"] else 0)))


def end(user, wanted: str, current: str | None) -> bool:
    """End one of the person's own sessions, never the one that asks. False when they have none by that id."""
    from .models import SignIn
    for session, data in _own(user):
        if public_id(session.session_key) != wanted or session.session_key == current:
            continue
        session.delete()
        SignIn.objects.filter(user=user, pk=data.get(SESSION_KEY) or 0).delete()
        audit.record(user.get_username(), "user.session.end", client=None, target_type="user",
                     target_id=user.get_username(), detail={"sessions": 1})
        return True
    return False


def end_others(user, current: str) -> int:
    from . import mfa
    ended = mfa.end_sessions(user, keep=current)
    audit.record(user.get_username(), "user.session.end", client=None, target_type="user", target_id=user.get_username(),
                 detail={"sessions": ended})
    return ended


def purge(now) -> int:
    from .models import SignIn
    return SignIn.objects.filter(seen__lt=now - KEPT).delete()[0]
