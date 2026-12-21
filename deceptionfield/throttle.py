"""Password guessing on /login/ (API-663). Ten wrong passwords for one user name from one address in 15 minutes
lock that pair; thirty from one address, whatever the names, lock the address. Either lasts 15 minutes, and a right
password is refused meanwhile. The second factor (mfa.py) remains the guard against a guessed password; this keeps
guessing slow and visible (`signin.lockout` in the audit log). Locking one address never locks the account itself,
so nobody can keep a person out from elsewhere."""
from datetime import timedelta

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from . import audit
from .models import SignInFailure

WINDOW = timedelta(minutes=15)
PER_NAME = 10
PER_ADDRESS = 30
REFUSED = "Too many failed sign-ins from this address. Wait 15 minutes and try again."


def _keys(username, address):
    name = (username or "").strip().lower()[:150]
    return ((f"name:{address}|{name}", PER_NAME), (f"address:{address}", PER_ADDRESS))


def locked(username, address):
    now = timezone.now()
    return SignInFailure.objects.filter(key__in=[key for key, _ in _keys(username, address)],
                                        locked_until__gt=now).exists()


def failed(username, address):
    now = timezone.now()
    with transaction.atomic():
        SignInFailure.objects.filter(since__lt=now - WINDOW, locked_until__isnull=True).delete()
        SignInFailure.objects.filter(locked_until__lt=now).delete()
        for key, limit in _keys(username, address):
            row, _ = SignInFailure.objects.select_for_update().get_or_create(key=key, defaults={"since": now})
            SignInFailure.objects.filter(pk=key).update(failures=F("failures") + 1)
            row.refresh_from_db()
            if row.failures >= limit and row.locked_until is None:
                row.locked_until = now + WINDOW
                row.save(update_fields=["locked_until"])
                audit.record("system", "signin.lockout", client=None, target_type="address", target_id=str(address),
                             detail={"failures": row.failures, "user": (username or "")[:150] if limit == PER_NAME else None})


def passed(username, address):
    SignInFailure.objects.filter(key=_keys(username, address)[0][0]).delete()
