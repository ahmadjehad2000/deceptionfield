"""A second administrator for what one stolen account must not do alone (docs/approvals.md).

While `approvals.second_admin` is on, an action listed here is refused the first time and asked for instead. Another
MSSP admin approves it in the console, and the person who asked then does it again, within an hour and once. Nothing is
done by the approval itself, so what happens is always what was asked, by whoever asked.

Off by default: it needs two administrators. Making an MSSP admin is not in the list because the console cannot; only
the host can (`deceptionfield grant`). manager.toml can switch it off (`[approvals] second_admin = false`) should the other admin be gone.
"""
import hashlib
import json
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone

from . import audit, config
from .models import Approval, OrgMembership

WAITS = timedelta(hours=24)  # How long a request waits for an answer.
STANDS = timedelta(hours=1)  # How long an approval can be used.

# Settings that decide what runs on every machine, who gets in and where backups can be read.
SETTINGS = frozenset({"agent_download_base", "sensor_image", "updates.url", "agents.auto_update", "agents.update_wait_hours",
                      "approvals.second_admin", "backups.certificate", "console.networks"})
SECTIONS = frozenset({"organization"})  # Single sign-on: it says who is whom.


class Needed(Exception):
    """The action waits for another administrator."""

    def __init__(self, approval):
        super().__init__(approval.pk)
        self.approval = approval


def on() -> bool:
    return bool(config.value("approvals.second_admin"))


def admins() -> int:
    return OrgMembership.objects.filter(role="mssp_admin", user__is_active=True).count()


def enough(value, _other):
    """The check of the setting itself: there has to be somebody to ask."""
    if value and admins() < 2:
        raise ValueError("This needs two active MSSP admins: add another one first (deceptionfield grant, on the host)")


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:32]


def need(user, kind: str, target: str, summary: str, value=None) -> None:
    """Return when `user` may do this now; raise Needed when another admin has to agree first. `value` is part of what
    is agreed to: the same setting with another value is another request."""
    if not on():
        return
    now, name = timezone.now(), user.get_username()
    key = {"kind": kind, "target": target[:200], "digest": digest(value)}
    with transaction.atomic():
        # One row at a time per person: two requests at once must not use one approval twice.
        get_user_model().objects.select_for_update().get(pk=user.pk)
        row = Approval.objects.filter(asked_by=name, state="approved", decided__gte=now - STANDS, **key).order_by("-pk").first()
        if row is not None:
            Approval.objects.filter(pk=row.pk).update(state="used", used=now)
            audit.record(name, "approval.use", client=None, target_type="approval", target_id=str(row.pk),
                         detail={"what": summary[:300], "approved_by": row.decided_by})
            return
        row = Approval.objects.filter(asked_by=name, state="waiting", asked__gte=now - WAITS, **key).first()
        if row is None:
            row = Approval.objects.create(asked_by=name, asked=now, summary=summary[:300], **key)
            audit.record(name, "approval.ask", client=None, target_type="approval", target_id=str(row.pk),
                         detail={"what": row.summary})
    raise Needed(row)


def decide(user, pk: int, approve: bool) -> Approval:
    """Approve or refuse a request; ValueError with the reason when `user` cannot."""
    now, name = timezone.now(), user.get_username()
    with transaction.atomic():
        row = Approval.objects.select_for_update().filter(pk=pk).first()
        if row is None:
            raise Approval.DoesNotExist
        if row.asked_by == name and approve:
            raise ValueError("Another MSSP admin has to approve what you asked for")
        if row.state != "waiting" or row.asked < now - WAITS:
            raise ValueError("This request is no longer open")
        row.state, row.decided_by, row.decided = "approved" if approve else "refused", name, now
        row.save(update_fields=["state", "decided_by", "decided"])
        audit.record(name, "approval.approve" if approve else "approval.refuse", client=None, target_type="approval",
                     target_id=str(row.pk), detail={"what": row.summary, "asked_by": row.asked_by})
    return row


def listing(limit=50) -> list[dict]:
    """The newest requests, open ones first."""
    now, out = timezone.now(), []
    for row in Approval.objects.order_by("-pk")[:limit]:
        state = row.state
        if state == "waiting" and row.asked < now - WAITS or state == "approved" and row.decided < now - STANDS:
            state = "expired"
        out.append({"id": row.pk, "what": row.summary, "asked_by": row.asked_by, "asked": row.asked, "state": state,
                    "decided_by": row.decided_by, "decided": row.decided})
    return sorted(out, key=lambda r: r["state"] != "waiting")


def waiting_for(user) -> int:
    """How many open requests of others `user` could answer."""
    return Approval.objects.filter(state="waiting", asked__gte=timezone.now() - WAITS).exclude(
        asked_by=user.get_username()).count() if on() else 0


def setting(user, key: str, value) -> None:
    """Before a setting is saved, or put back (`value` None)."""
    if key not in SETTINGS or key == "agents.auto_update" and value is False or key == "approvals.second_admin" and value is True:
        return  # Stopping updates, and turning this on, make nothing worse.
    spec = config.KEYS[key]
    shown = "its default" if value is None else "a new certificate" if key == "backups.certificate" else str(value)[:120]
    need(user, "setting", key, f"Set {spec.label} to {shown}", value)


def section(user, name: str, value) -> None:
    if name in SECTIONS:
        need(user, "section", name, f"Change {config.SECTIONS[name]['label']}" if value is not None else
             f"Remove {config.SECTIONS[name]['label']}", value)
