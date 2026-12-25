"""Enrolment tokens: an agent redeems one to become a sensor. Only the digest is stored, never logged.

A `single` token enrols one agent; a `fleet` token, for RMM scripts, enrols up to `max_uses` agents.
"""
import re
import secrets
import unicodedata
from datetime import timedelta

import yaml
from django.db import transaction
from django.utils import timezone
from pydantic import ValidationError

from . import audit, deploykit, services, tenancy
from .models import EnrollmentToken, Organization, Sensor, Site

PREFIX = "dfe_"
DAYS = 1  # A single token's life.
FLEET_USES = (1, 1000, 100)  # A fleet token's max_uses: minimum, maximum, default.
FLEET_DAYS = (1, 30, 7)  # A fleet token's life in days: minimum, maximum, default.
REJECTED = "Enrolment token is not valid"  # One message for every dead token, so a caller learns nothing.


class Rejected(Exception):
    def __init__(self):
        super().__init__(REJECTED)


# The only legal moves of a token's `state`, by (kind, from); used, exhausted and revoked are final.
TRANSITIONS = {
    ("single", "unused"): {"used", "revoked"},
    ("fleet", "unused"): {"active", "revoked"},
    ("fleet", "active"): {"active", "exhausted", "revoked"},
}
# Each legal move -> the audit timestamp field it sets, or None. `used` is the first use.
STAMP = {
    ("unused", "used"): "used",
    ("unused", "active"): "used",
    ("unused", "revoked"): "revoked",
    ("active", "active"): None,
    ("active", "exhausted"): "exhausted",
    ("active", "revoked"): "revoked",
}
LIVE = ("unused", "active")  # States that can still enrol; past `expires` they are listed as expired.


def _move(row, to):
    """Move a locked token to state `to` in memory; return the fields changed. ValueError if the table forbids it."""
    if to not in TRANSITIONS.get((row.kind, row.state), ()):
        raise ValueError(f"A {row.state} {row.kind} token cannot become {to}")
    field = STAMP[(row.state, to)]
    row.state = to
    if field is None:
        return ["state"]
    setattr(row, field, timezone.now())
    return ["state", field]


def _transition(row, to):
    """Revoke a locked token and save it, stamping its audit timestamp; ValueError if the table forbids it.

    Only revocation goes through here: the moves that take a use (to used, active or exhausted) also change
    `uses`, so `claim` owns them and makes them in a single write.
    """
    if to != "revoked":
        raise ValueError(f"A token becomes {to} only by being claimed")
    row.save(update_fields=_move(row, to))


def _claim_path(row):
    """The states one more use moves this token through; a 1-use fleet token passes active on its way to exhausted."""
    if row.kind == "single":
        return ["used"]
    first = ["active"] if row.state == "unused" else []
    if row.uses + 1 >= row.max_uses:
        return first + ["exhausted"]
    return first or ["active"]


def _bounded(name, value, bounds):
    low, high, default = bounds
    if value is None:
        return default
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be a whole number from {low} to {high}")
    return value


def _limits(kind, max_uses, days):
    """(max_uses, days) for a new token of `kind`; ValueError on a bad kind or value."""
    if kind == "single":
        if max_uses is not None or days is not None:
            raise ValueError("A single token has one use and lasts one day")
        return 1, DAYS
    if kind == "fleet":
        return _bounded("max_uses", max_uses, FLEET_USES), _bounded("days", days, FLEET_DAYS)
    raise ValueError("Token kind must be single or fleet")


def site_name(client_slug: str, site: str, reserve: int = 0) -> str:
    """The site an enrolment for `site` lands in: an existing site of this client by that exact name (WIRE-002), else
    `<client>-<site>`. When that is longer than a site name may be, the client part is cut and a stable digest of the
    whole client identifier added, so a long client identifier still gets its sites (UI-186). `reserve` leaves room
    for a suffix the caller adds (a sensor named `<site>-net`)."""
    limit = tenancy.SLUG_MAX - reserve
    if len(site) <= limit and Site.objects.filter(pk=site, client_id=client_slug).exists():
        return site
    name = f"{client_slug}-{site}"
    if len(name) <= limit:
        return name
    import hashlib
    tag = hashlib.sha256(client_slug.encode()).hexdigest()[:6]
    keep = limit - len(site) - len(tag) - 2
    if keep < 1:
        raise ValueError(f"Site name is too long: use at most {limit - 9} characters")
    return f"{client_slug[:keep].rstrip('-')}-{tag}-{site}"


STARTS = ("plan", "nothing", "manifest")


def _template(start, source, site):
    """The manifest a token starts its agents with, checked now, so a bad one is refused to the person who wrote it and
    not to the agent; None for the other starts."""
    if (start == "manifest") != bool(source):
        raise ValueError("Give a manifest with start \"manifest\", and only then")
    if start not in STARTS:
        raise ValueError("An agent starts with the plan, nothing or a manifest")
    if not source:
        return None
    if len(source) > 128000:
        raise ValueError("Manifest exceeds 128 KB")
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError:
        raise ValueError("The manifest is not valid YAML") from None
    if not isinstance(data, dict):
        raise ValueError("The manifest is not a YAML mapping")
    try:
        return services.authored({"schema_version": 1, **data, "site": site, "sensor": "agent"})
    except ValidationError as error:
        first = error.errors()[0]
        raise ValueError(f"The manifest is refused at {'.'.join(map(str, first['loc'])) or 'its top'}: {first['msg']}") from None


def issue(actor, client_slug, site, kind="single", max_uses=None, days=None, start="plan", manifest=None, group="agent"):
    """Return the raw token for `site` (created when absent) of a client; client admin or MSSP admin. Its agents join
    `group` and start with the client's plan, with nothing, or with `manifest` (YAML)."""
    max_uses, days = _limits(kind, max_uses, days)
    site_name_ = site_name(client_slug, site)
    template = _template(start, manifest, site_name_)
    with transaction.atomic():
        # Serializes with deployments, so a repeated request sees the site the first one created.
        Organization.objects.select_for_update().get(pk=tenancy._organization().pk)
        client = tenancy._authorized_client(actor, client_slug)
        existing = Site.objects.filter(pk=site_name_).first()
        if existing is None:
            row_site = tenancy.create_site(actor, client.slug, site_name_)
        elif existing.client_id != client.slug:
            raise ValueError(tenancy.SITE_TAKEN)
        else:
            row_site = existing
        raw = PREFIX + secrets.token_urlsafe(32)
        row = EnrollmentToken.objects.create(site=row_site, digest=services.digest(raw),
                                             created_by=None if isinstance(actor, tenancy.SystemActor) else actor,
                                             made_by=tenancy._label(actor),
                                             kind=kind, max_uses=max_uses, start=start, manifest=template, group=group,
                                             expires=timezone.now() + timedelta(days=days))
        audit.record(tenancy._label(actor), "enrollment.issue", client=client, target_type="enrollment",
                     target_id=row.pk, detail={"site": site_name_, "kind": kind, "max_uses": max_uses, "start": start,
                                               "group": group})
    return {"token": raw, "site": site_name_, "expires": row.expires, "kind": kind, "max_uses": max_uses}


def claim(raw_token):
    """Lock the token and take one use; Rejected for unknown, spent, revoked, expired or archived-client tokens.

    The row lock is held to the end of the caller's transaction, so concurrent claims of a token's last use
    serialize and only one succeeds. Callers wrap this in an outer transaction.atomic so a later failure releases
    the claim.
    """
    with transaction.atomic():
        row = EnrollmentToken.objects.select_for_update().select_related("site__client").filter(
            digest=services.digest(raw_token)).first()
        if row is None or row.expires <= timezone.now() or row.site.client.archived:
            raise Rejected
        try:
            fields = {"uses"}
            for to in _claim_path(row):
                fields.update(_move(row, to))
        except ValueError:
            raise Rejected from None
        row.uses += 1
        row.save(update_fields=sorted(fields))  # One write, so the constraints see only the final state.
    return row


def list_tokens(actor, client_slug):
    """The client's tokens, newest first; never the token or its digest. `expired` is derived, not stored."""
    client = tenancy._authorized_client(actor, client_slug)
    now = timezone.now()
    rows = EnrollmentToken.objects.filter(site__client=client).select_related("site", "created_by").order_by("-pk")
    return [{"id": row.pk, "site": row.site_id, "created": row.created, "expires": row.expires, "used": row.used,
             "sensor": row.sensor_id, "made_by": row.made_by or (row.created_by.get_username() if row.created_by else ""),
             "start": row.start, "group": row.group, "kind": row.kind, "uses": row.uses, "max_uses": row.max_uses,
             "state": "expired" if row.state in LIVE and row.expires <= now else row.state} for row in rows]


def revoke_token(actor, client_slug, token_id):
    """Revoke an unused or active token of this client; False if the client has none with this id."""
    with transaction.atomic():
        client = tenancy._authorized_client(actor, client_slug)
        row = EnrollmentToken.objects.select_for_update().filter(site__client=client, pk=token_id).first()
        if row is None:
            return False
        try:
            _transition(row, "revoked")
        except ValueError:
            raise ValueError("Only an unused or active token can be revoked") from None
        audit.record(tenancy._label(actor), "enrollment.revoke", client=client, target_type="enrollment",
                     target_id=row.pk, detail={"site": row.site_id})
    return True


def _sensor_name(hostname):
    """A free sensor name from the hostname: ASCII slug, `agent` when empty, numeric suffix on collision."""
    folded = unicodedata.normalize("NFKD", hostname).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", folded.lower()).strip("-")
    if not slug or not slug[0].isalpha():
        slug = f"agent-{slug}".strip("-")
    slug = slug[:tenancy.SLUG_MAX].rstrip("-")
    name, number = slug, 1
    while Sensor.objects.filter(pk=name).exists():
        number += 1
        suffix = f"-{number}"
        name = slug[:tenancy.SLUG_MAX - len(suffix)].rstrip("-") + suffix
    return name


def redeem(raw_token, hostname, agent):
    """Return (sensor, raw credential): claim the token and create the agent's sensor with what the token starts it
    with. One that starts with nothing or with its own manifest never gets the plan's files behind anyone's back
    (Sensor.endpoint_placement is already `placed`); an item aimed at it still reaches it."""
    with transaction.atomic():
        # Claim first, so bogus tokens never wait on the global lock; a failure below releases the claim.
        row = claim(raw_token)
        # Serializes name allocation.
        Organization.objects.select_for_update().get(pk=tenancy._organization().pk)
        site = row.site
        name = _sensor_name(hostname)
        credential = services.enroll(site.pk, name, row.group)
        if row.start == "plan":
            endpoint = deploykit.FILE_DECOY in agent.get("capabilities", [])
            sensor = services.change(name, "apply", "agent", manifest=deploykit._manifest(
                site.client, site.pk, name, endpoint=endpoint, group=row.group))
        else:
            Sensor.objects.filter(pk=name).update(endpoint_placement="placed")
            if row.start == "manifest":
                services.change(name, "apply", "agent",
                                manifest=services.validate_manifest({**row.manifest, "site": site.pk, "sensor": name}))
            sensor = Sensor.objects.get(pk=name)
        if row.kind == "single":  # A fleet token enrols many sensors; each names its token in the audit.
            row.sensor = sensor
            row.save(update_fields=["sensor"])
        audit.record("agent", "enrollment.redeem", client=site.client, target_type="sensor", target_id=name,
                     detail={"site": site.pk, "agent": agent, "token": row.pk, "uses": row.uses})
    return sensor, credential
