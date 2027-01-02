"""A password planted at one client, used at another (docs/breadcrumbs.md, "Used at another client").

A decoy recognises the passwords planted for its own client (services.honey_passwords). With a client's `any_bait`
switch on, its decoys also recognise those of every other client: for a decoy on the internet, or a client of its own
that only holds decoys, where a thief from anywhere may turn up. Two incidents follow:

- where it was used: `breadcrumb-followed`, "planted at another client". Nobody is named: the observation, its finding,
  records and notices hold MATCH and no more.
- where it was stolen: the same rule on an observation of the owner's own stand-in sensor (canaries.token_sensor), which
  names the host or account and says "used at another client".

Only the provider's own people see which two belong together (`link`, by their role on the organization).

The first incident is raised with the sign-in. The second needs the other site's lock, so it is written down with the
first (Elsewhere, in the same transaction) and raised after it (`tell`), by the same request or by the worker's next
minute.

Every password of every client is held in this process's memory for KEPT, in lookups made for thousands of guesses a
minute. A password that came in clear is looked up. Where only a proof of it came (SMB, RDP, MySQL, a digest from a
standard sensor), each candidate has to be tried, or could match by chance: only those planted for the very user name
that was tried are, and at most CANDIDATES_MAX of them (`status` says when that is not all). VNC has no user name, and
is not compared.
"""
from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from . import capture, credentials, tenancy
from .models import Client, Elsewhere, Observation, Site

MATCH = "elsewhere"  # What the sign-in's observation says of the password: planted, and not here.
PROVENANCE = "elsewhere"
KEPT = 60  # Seconds the lookups are used before they are read again.
CANDIDATES_MAX = 5000
FOLD = timedelta(hours=1)  # One incident a theft and source, however often the password is tried.


def _user(name) -> str:
    """`CORP\\Name`, `name@corp.example` and `name` are one user name here."""
    return str(name or "").rpartition("\\")[2].partition("@")[0].casefold()


class Lookups:
    """Every planted password of the live clients, with whose it is: (client, label)."""

    def __init__(self):
        from . import services
        self.at = time.monotonic()
        self.clear, self.by_user, self.total = defaultdict(list), defaultdict(list), 0
        for client in Client.objects.filter(archived=False):
            for secret, label, user in services.planted_passwords(client):
                sent = capture.password(secret)
                if (sent["password_length"], sent["password_digest"]) in credentials.common():
                    continue  # An account whose owner chose a password anyone guesses.
                self.total += 1
                owner, name = (client.pk, label), _user(user)
                self.clear[capture.printable(secret.encode(), capture.PASSWORD_KEPT_MAX)].append((owner, name))
                if name:
                    self.by_user[name].append((secret, owner))

    @property
    def most(self) -> int:
        return max(map(len, self.by_user.values()), default=0)


_held: Lookups | None = None
_making = threading.Lock()


def lookups() -> Lookups:
    global _held
    held = _held
    if held is None or time.monotonic() - held.at > KEPT:
        with _making:
            if _held is held:
                _held = Lookups()
            held = _held
    return held


def forget() -> None:
    """Read them again at the next sign-in (tests, and a switch just turned on)."""
    global _held
    _held = None


def find(client_id, credential):
    """(client, label) of the other client's planted password a sign-in used, or None."""
    if credential.get("method") == "vnc" or not (credential.get("password") is not None or credential.get("challenge")
                                                 or credential.get("password_digest")):
        return None
    held, user = lookups(), _user(credential.get("username"))
    if credential.get("password") is not None:
        for (owner, label), name in held.clear.get(credential["password"], ()):
            # A generated password is proof by itself; one an admin chose for an account goes with its name.
            if owner != client_id and (label.startswith(("breadcrumb:", "trail:")) or not name or name == user):
                return owner, label
        return None
    if not user:
        return None
    others = [row for row in held.by_user.get(user, ()) if row[1][0] != client_id][:CANDIDATES_MAX]
    return credentials._matches(credential, others)


def note(saved, owners) -> bool:
    """Write down which of these new observations used another client's password, for `tell`; in the caller's
    transaction. `owners` is {event id: (client, label)}. True when there is something to tell."""
    rows = []
    for obs in saved:
        if obs.event_id in owners and not obs.exception:
            owner, label = owners[obs.event_id]
            rows.append(Elsewhere(used=obs, owner_id=owner, label=label, source=obs.peer, at=obs.observed))
    Elsewhere.objects.bulk_create(rows)
    return bool(rows)


def _home(row):
    """The owner's site the password was planted on, or None when that is gone."""
    from . import breadcrumbs, trails
    found = breadcrumbs.located(row.label)
    if found:
        return Site.objects.filter(client=row.owner_id, sensor__name=found[1]).first()
    if read := trails.located(row.label):
        return Site.objects.filter(client=row.owner_id, sensor__name=read[0]).first()
    return Site.objects.filter(client=row.owner_id, canarytoken__pk=int(row.label.rpartition(":")[2])).first()


def tell(limit=200) -> int:
    """Raise the owners' incidents that are still owed; how many."""
    told = 0
    for pk in list(Elsewhere.objects.filter(told__isnull=True).order_by("pk").values_list("pk", flat=True)[:limit]):
        with transaction.atomic():
            row = (Elsewhere.objects.select_for_update(skip_locked=True, of=("self",)).select_related("used")
                   .filter(pk=pk, told__isnull=True).first())
            if row is None:
                continue
            before = (Elsewhere.objects.filter(owner=row.owner_id, label=row.label, source=row.source, planted__isnull=False,
                                               at__gt=row.at - FOLD).order_by("-pk").first())
            if before is not None:
                row.planted_id = before.planted_id
            elif (site := _home(row)) is not None:
                row.planted = _raise(row, site)
                told += 1
            row.told = timezone.now()
            row.save(update_fields=["planted", "told"])
    return told


def _raise(row, site) -> Observation:
    """The observation on the owner's side. It says what was used and from where, and nothing of the other client: not
    its decoy, and no name the source typed there but the planted one."""
    from . import canaries, services
    tried = ((row.used.detail or {}).get("credential") or {}) if row.used else {}
    names = {user for _, label, user in services.planted_passwords(row.owner) if label == row.label}
    credential = {"method": tried.get("method", "form"), "match": row.label}
    if _user(tried.get("username")) in {_user(name) for name in names} - {""}:
        credential["username"] = next(iter(names))
    sensor, revision = canaries.token_sensor(site)
    event = uuid.uuid4()
    saved = services.admit(sensor, {event: Observation(
        sensor=sensor, event_id=event, revision=revision, observed=row.at, listener=PROVENANCE, peer=row.source,
        peer_topology="direct", action="sign-in", outcome=PROVENANCE, provenance=PROVENANCE,
        detail={"v": 1, "credential": credential})})
    return saved[0]


def link(obs, staff: bool) -> dict | None:
    """The other half of a password that crossed clients, for the provider's own people: which client, and its
    incident. None for everyone else, and for any other observation."""
    if not staff:
        return None
    row = (Elsewhere.objects.select_related("used__finding", "used__sensor__site__client", "planted__finding", "owner")
           .filter(used=obs).first() if obs.provenance != PROVENANCE else
           Elsewhere.objects.select_related("used__finding", "used__sensor__site__client").filter(planted=obs)
           .order_by("-pk").first())
    if row is None:
        return None
    other = row.used if obs.provenance == PROVENANCE else row.planted
    client = row.owner if obs.provenance != PROVENANCE else other.sensor.site.client if other else None
    if client is None:
        return None
    return {"client": client.pk, "name": client.name, "incident": getattr(getattr(other, "finding", None), "incident_id", None),
            "side": "used" if obs.provenance == PROVENANCE else "planted"}


def status(client) -> dict:
    """The switch, and what it compares with."""
    held = lookups() if client.any_bait else None
    return {"on": client.any_bait, "passwords": held.total if held else None,
            "complete": held is None or held.most <= CANDIDATES_MAX, "limit": CANDIDATES_MAX}


def switch(actor, slug, on: bool):
    """MSSP admins only: it compares one client's sign-ins with every other's planted passwords. Audited."""
    from . import audit
    with transaction.atomic():
        tenancy._require_org_admin(actor)
        client = tenancy._locked_client(slug)
        if client.any_bait != on:
            client.any_bait = on
            client.save(update_fields=["any_bait"])
            audit.record(tenancy._label(actor), f"client.any_bait.{'on' if on else 'off'}", client=client,
                         target_type="client", target_id=slug)
    forget()
    return client
