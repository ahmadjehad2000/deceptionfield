"""Tenancy administration: clients, sites, grants and organization mode. Every success writes one audit event."""
from dataclasses import dataclass
import re

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.utils import timezone

from . import access, audit
from .contracts import NAME_PATTERN
from .models import Client, ClientMembership, Invitation, Membership, OrgMembership, Site

ORG_ROLES = ("mssp_admin", "mssp_analyst")
CLIENT_ROLES = ("client_admin", "client_viewer")
ADMIN_CLIENT_ROLES = ("mssp_admin", "client_admin")
LAST_ADMIN = "At least one MSSP admin is required"
SITE_TAKEN = "Site name is not available"
SLUG_MAX = 50  # Client.slug and Site.name are SlugFields of this length, tighter than the manifest's 63.
BAD_SLUG = ("Use 1 to 50 lowercase letters, digits and hyphens, starting with a letter "
            "(the manifest name rule)")


def _check_slug(slug):
    """Client and site slugs must be valid manifest names, or manifests could never name the site."""
    if not isinstance(slug, str) or len(slug) > SLUG_MAX or not re.fullmatch(NAME_PATTERN, slug):
        raise ValueError(BAD_SLUG)


@dataclass(frozen=True)
class SystemActor:
    """A non-user actor (CLI, setup) that bypasses role checks but is still audited."""
    name: str


def _label(actor):
    return actor.name if isinstance(actor, SystemActor) else actor.get_username()


def _require(allowed):
    if not allowed:
        raise PermissionError("You do not have permission to do that")


def _require_org_admin(actor):
    _require(isinstance(actor, SystemActor) or access.is_org_admin(actor))


def _deny(actor, problem):
    """Users get one PermissionError for unknown, archived and unauthorised targets; system actors get the reason."""
    if isinstance(actor, SystemActor):
        raise ValueError(problem)
    raise PermissionError("You do not have permission to do that")


def _authorized_client(actor, value, system_may_use_archived=False):
    client = value if isinstance(value, Client) else Client.objects.filter(pk=value).first()
    if client is None:
        _deny(actor, f"Unknown client: {value}")
    if client.archived and not (system_may_use_archived and isinstance(actor, SystemActor)):
        _deny(actor, "Client is archived")
    if not isinstance(actor, SystemActor):
        _require(access.client_roles(actor).get(client.slug) in ADMIN_CLIENT_ROLES)
    return client


def _authorized_site(actor, value, system_may_use_archived=False):
    site = value if isinstance(value, Site) else Site.objects.select_related("client").filter(pk=value).first()
    if site is None:
        _deny(actor, f"Unknown site: {value}")
    if site.client.archived and not (system_may_use_archived and isinstance(actor, SystemActor)):
        _deny(actor, "Client is archived")
    if not isinstance(actor, SystemActor):
        _require(access.site_roles(actor).get(site.name) == "operator")
    return site


def _organization():
    from .bootstrap import ensure_default_client
    return ensure_default_client().organization


def _client(value):
    if isinstance(value, Client):
        return value
    try:
        return Client.objects.get(pk=value)
    except Client.DoesNotExist:
        raise ValueError(f"Unknown client: {value}") from None


def _other_live_admins(organization, user):
    """Lock the active mssp_admin grants and report whether someone besides `user` holds one."""
    admins = OrgMembership.objects.select_for_update().filter(
        organization=organization, role="mssp_admin", user__is_active=True)
    return any(row.user_id != user.pk for row in admins)


def _lock_user(user):
    """Serialise a change of a user's authority with that user issuing invitations."""
    get_user_model().objects.select_for_update(no_key=True).filter(pk=user.pk).first()


def _drop_dead_invitations(user):
    """Delete the pending invitations `user` could no longer issue, so that regaining a role revives none."""
    kept = [slug for slug, role in access.client_roles(user).items() if role in ADMIN_CLIENT_ROLES]
    Invitation.objects.filter(invited_by=user, accepted__isnull=True).exclude(client_id__in=kept).delete()


def create_client(actor, slug, name, profile=None):
    _check_slug(slug)
    name = (name or "").strip()
    if not name:  # Every client has a name people read: reports, usage and the console show it (OPS-007).
        raise ValueError("A client needs a name")
    if len(name) > 120:
        raise ValueError("A client name is at most 120 characters")
    with transaction.atomic():
        organization = _organization()
        _require_org_admin(actor)
        exists = f"Client already exists: {slug}"
        if Client.objects.filter(pk=slug).exists():
            raise ValueError(exists)
        if organization.mode == "single" and Client.objects.filter(archived=False).exclude(pk="default").exists():
            raise ValueError("Switch to MSSP mode to add more clients")
        try:
            with transaction.atomic():
                client = Client.objects.create(slug=slug, organization=organization, name=name, profile=profile or {},
                                               trails=True, trails_since=timezone.now())
        except IntegrityError:
            raise ValueError(exists) from None  # A concurrent request created the same slug after the check above.
        audit.record(_label(actor), "client.create", client=client, target_type="client", target_id=slug,
                     detail={"name": name})
    return client


def _locked_client(slug):
    try:
        return Client.objects.select_for_update().get(pk=slug)
    except Client.DoesNotExist:
        raise ValueError(f"Unknown client: {slug}") from None


def archive_client(actor, slug):
    """Archive a client: its sites grant nothing and its sensors are refused on the wire. Reversible."""
    with transaction.atomic():
        organization = _organization()
        _require_org_admin(actor)
        # Lock every client of the organization so two concurrent archives cannot both leave zero live clients.
        list(Client.objects.select_for_update().filter(organization=organization).values_list("pk", flat=True))
        client = _locked_client(slug)
        if client.archived:
            raise ValueError(f"Client is already archived: {slug}")
        if not Client.objects.filter(archived=False).exclude(pk=client.pk).exists():
            raise ValueError("At least one live client is required")
        client.archived = True
        client.save(update_fields=["archived"])
        Invitation.objects.filter(client=client, accepted__isnull=True).delete()
        audit.record(_label(actor), "client.archive", client=client, target_type="client", target_id=slug)
    return client


def unarchive_client(actor, slug):
    with transaction.atomic():
        organization = _organization()
        _require_org_admin(actor)
        client = _locked_client(slug)
        if not client.archived:
            raise ValueError(f"Client is not archived: {slug}")
        if organization.mode == "single" and client.pk != "default" and \
                Client.objects.filter(archived=False).exclude(pk__in=[client.pk, "default"]).exists():
            raise ValueError("Switch to MSSP mode to add more clients")
        client.archived = False
        client.save(update_fields=["archived"])
        audit.record(_label(actor), "client.unarchive", client=client, target_type="client", target_id=slug)
    return client


def set_client_quota(actor, slug, quota):
    """Set a client's retained-observation quota (the sum across its sites). Admin-only; audited."""
    # At least 1, as a site's: 0 would refuse every event of the client without saying so (OPS-013).
    if isinstance(quota, bool) or not isinstance(quota, int) or quota < 1:
        raise ValueError("Quota must be a whole number of at least 1")
    with transaction.atomic():
        _organization()
        _require_org_admin(actor)
        try:
            client = Client.objects.select_for_update().get(pk=slug)
        except Client.DoesNotExist:
            raise ValueError(f"Unknown client: {slug}") from None
        previous = client.quota
        if previous == quota:
            return client
        client.quota = quota
        client.save(update_fields=["quota"])
        audit.record(_label(actor), "client.quota", client=client, target_type="client", target_id=slug,
                     detail={"from": previous, "to": quota})
    return client


def set_site_quota(actor, site, quota):
    """Set a site's retained-observation quota. Admin-only; audited as `site.quota` (OPS-015)."""
    if isinstance(quota, bool) or not isinstance(quota, int) or quota < 1:
        raise ValueError("Quota must be a whole number of at least 1")
    with transaction.atomic():
        _organization()
        _require_org_admin(actor)
        try:
            row = Site.objects.select_for_update().get(pk=site)
        except Site.DoesNotExist:
            raise ValueError(f"Unknown site: {site}") from None
        previous = row.quota
        if previous == quota:
            return row
        row.quota = quota
        row.save(update_fields=["quota"])
        audit.record(_label(actor), "site.quota", client=row.client, target_type="site", target_id=row.pk,
                     detail={"from": previous, "to": quota})
    return row


def set_client_ai(actor, slug, state):
    """Turn a client's AI opt-in `on` or `off` (ai.AI_TRANSITIONS): the only writer of `Client.ai`. The MSSP admin
    or the client's admin; audited. Setting the state it already has changes and audits nothing."""
    from .ai import AI_STATES, AI_TRANSITIONS

    if state not in AI_STATES:
        raise ValueError("AI is on or off")
    with transaction.atomic():
        _organization()
        _authorized_client(actor, slug)
        client = _locked_client(slug)
        if client.ai == state:
            return client
        event = "enable" if state == "on" else "disable"
        client.ai = AI_TRANSITIONS[client.ai, event]
        client.save(update_fields=["ai"])
        audit.record(_label(actor), f"client.ai.{event}", client=client, target_type="client", target_id=slug)
    return client


def set_agent_updates(actor, slug, on: bool):
    """Pause (`on` False) or resume automatic agent updates for one client (agentupdate.py). The MSSP admin or the
    client's admin; audited. Setting the value it already has changes and audits nothing."""
    with transaction.atomic():
        _organization()
        _authorized_client(actor, slug)
        client = _locked_client(slug)
        if client.agent_updates == on:
            return client
        client.agent_updates = on
        client.save(update_fields=["agent_updates"])
        audit.record(_label(actor), f"client.agent_updates.{'resume' if on else 'pause'}", client=client,
                     target_type="client", target_id=slug)
    return client


def set_persona(actor, slug, domain: str | None, reroll: bool):
    """Set the NetBIOS domain the client's decoys claim (`domain`; "" makes one from the name, None keeps it), and
    with `reroll` give its sensors new personas. The MSSP admin or the client's admin; audited. Sensors take the
    change at their next sync."""
    from . import persona
    with transaction.atomic():
        _organization()
        _authorized_client(actor, slug)
        client = _locked_client(slug)
        changed = []
        if domain is not None and persona.netbios(domain) != client.persona_domain:
            client.persona_domain = persona.netbios(domain)
            changed.append("persona_domain")
        if reroll:
            client.persona_seed = persona.new_seed()
            changed.append("persona_seed")
        if not changed:
            return client
        client.save(update_fields=changed)
        audit.record(_label(actor), "client.persona", client=client, target_type="client", target_id=slug,
                     detail={"domain": client.persona_domain, "reroll": reroll})
    return client


def set_canary_base(actor, slug, address: str):
    """Where this client's canary links point (canaries.base_url); empty: where every client's do. MSSP admins only:
    the manager answers to that host name too (config.AllowedHosts). Audited."""
    from . import config
    address = (address or "").strip().rstrip("/")
    if len(address) > 200:
        raise ValueError("Use an address of at most 200 characters")
    config._url(address, None)
    if "?" in address or "#" in address:
        raise ValueError("Use an address without ? or #")
    with transaction.atomic():
        _require_org_admin(actor)
        client = _locked_client(slug)
        if client.canary_base == address:
            return client
        before, client.canary_base = client.canary_base, address
        client.save(update_fields=["canary_base"])
        audit.record(_label(actor), "client.canary_address", client=client, target_type="client", target_id=slug,
                     detail={"from": before, "to": address})
    config.forget_link_hosts()
    return client


def set_llm_replies(actor, slug, on: bool):
    """Let (`on`) or stop this client's decoys answering with the self-hosted model (replies.py). The MSSP admin
    or the client's admin; audited. Setting the value it already has changes and audits nothing."""
    with transaction.atomic():
        _organization()
        _authorized_client(actor, slug)
        client = _locked_client(slug)
        if client.llm_replies == on:
            return client
        client.llm_replies = on
        client.save(update_fields=["llm_replies"])
        audit.record(_label(actor), f"client.llm_replies.{'on' if on else 'off'}", client=client,
                     target_type="client", target_id=slug)
    return client


def set_deception(actor, slug, trails: bool | None = None, maze: bool | None = None):
    """Switch a client's trails from decoy to decoy (trails.py), or the endless pages of its web decoys. The MSSP admin
    or the client's admin; audited. Setting what is already set changes and audits nothing."""
    from . import trails as laid
    with transaction.atomic():
        _organization()
        _authorized_client(actor, slug)
        client = _locked_client(slug)
        for name, on in (("trails", trails), ("maze", maze)):
            if on is None or getattr(client, name) == on:
                continue
            setattr(client, name, on)
            if name == "trails" and on and client.trails_since is None:
                client.trails_since = timezone.now()
            client.save(update_fields=[name, "trails_since"])
            audit.record(_label(actor), f"client.{name}.{'on' if on else 'off'}", client=client, target_type="client", target_id=slug)
    laid.forget()
    return client


def create_site(actor, client_slug, slug):
    _check_slug(slug)
    with transaction.atomic():
        _organization()
        client = _authorized_client(actor, client_slug)
        if Site.objects.filter(pk=slug).exists():
            # Site names are global; users learn only that a name is taken, never which client holds it.
            raise ValueError(f"Site already exists: {slug}" if isinstance(actor, SystemActor) else SITE_TAKEN)
        site = Site.objects.create(name=slug, client=client)
        audit.record(_label(actor), "site.create", client=client, target_type="site", target_id=slug)
    return site


def _one_target(org_role, client, client_role, site, site_role):
    kinds = [kind for kind, present in (("org", org_role is not None), ("client", client is not None or client_role is not None),
                                        ("site", site is not None or site_role is not None)) if present]
    if len(kinds) != 1:
        raise ValueError("Specify exactly one of an org role, a client and role, or a site and role")
    kind = kinds[0]
    if kind == "client" and (client is None or client_role is None):
        raise ValueError("A client grant needs both a client and a client role")
    if kind == "site" and (site is None or site_role is None):
        raise ValueError("A site grant needs both a site and a site role")
    return kind


def _role_of(rows):
    return rows.values_list("role", flat=True).first()


def grant(actor, user, *, org_role=None, client=None, client_role=None, site=None, site_role=None):
    kind = _one_target(org_role, client, client_role, site, site_role)
    with transaction.atomic():
        organization = _organization()
        _lock_user(user)
        if kind == "org":
            if org_role not in ORG_ROLES:
                raise ValueError(f"Unknown organization role: {org_role}")
            _require_org_admin(actor)
            if org_role != "mssp_admin" and not _other_live_admins(organization, user) and \
                    OrgMembership.objects.filter(organization=organization, user=user, role="mssp_admin").exists():
                raise ValueError(LAST_ADMIN)
            before = _role_of(OrgMembership.objects.filter(organization=organization, user=user))
            OrgMembership.objects.update_or_create(organization=organization, user=user, defaults={"role": org_role})
            scope, target_type, target_id, role = None, "organization", organization.slug, org_role
        elif kind == "client":
            if client_role not in CLIENT_ROLES:
                raise ValueError(f"Unknown client role: {client_role}")
            target = _authorized_client(actor, client)
            before = _role_of(ClientMembership.objects.filter(client=target, user=user))
            ClientMembership.objects.update_or_create(client=target, user=user, defaults={"role": client_role})
            scope, target_type, target_id, role = target, "client", target.slug, client_role
        else:
            if site_role not in access.ROLE_ORDER:
                raise ValueError(f"Unknown site role: {site_role}")
            target = _authorized_site(actor, site)
            before = _role_of(Membership.objects.filter(site=target, user=user))
            Membership.objects.update_or_create(site=target, user=user, defaults={"role": site_role})
            scope, target_type, target_id, role = target.client, "site", target.name, site_role
        if kind != "site":
            _drop_dead_invitations(user)
        if before == role:  # Nothing changed: no audit row that says something did (OPS-043).
            return
        audit.record(_label(actor), "grant", client=scope, target_type=target_type, target_id=target_id,
                     detail={"user": user.get_username(), "role": role})


def revoke(actor, user, *, org=False, client=None, site=None):
    if sum((bool(org), client is not None, site is not None)) != 1:
        raise ValueError("Specify exactly one of org, client or site")
    with transaction.atomic():
        organization = _organization()
        _lock_user(user)
        if org:
            _require_org_admin(actor)
            row = OrgMembership.objects.filter(organization=organization, user=user).first()
            if row is None:
                raise ValueError(f"{user.get_username()} has no organization role")
            if row.role == "mssp_admin" and not _other_live_admins(organization, user):
                raise ValueError(LAST_ADMIN)
            row.delete()
            scope, target_type, target_id, role = None, "organization", organization.slug, row.role
        elif client is not None:
            # System actors may clean up grants on archived clients; users may not (R10, R19).
            target = _authorized_client(actor, client, system_may_use_archived=True)
            row = ClientMembership.objects.filter(client=target, user=user).first()
            if row is None:
                raise ValueError(f"{user.get_username()} has no role on client {target.slug}")
            row.delete()
            scope, target_type, target_id, role = target, "client", target.slug, row.role
        else:
            target = _authorized_site(actor, site, system_may_use_archived=True)
            row = Membership.objects.filter(site=target, user=user).first()
            if row is None:
                raise ValueError(f"{user.get_username()} has no role on site {target.name}")
            row.delete()
            scope, target_type, target_id, role = target.client, "site", target.name, row.role
        if site is None:
            _drop_dead_invitations(user)
        audit.record(_label(actor), "revoke", client=scope, target_type=target_type, target_id=target_id,
                     detail={"user": user.get_username(), "role": role})


def set_mode(actor, mode):
    if mode not in ("single", "mssp"):
        raise ValueError("Mode must be single or mssp")
    with transaction.atomic():
        organization = _organization()
        _require_org_admin(actor)
        if mode == "single" and Client.objects.filter(archived=False).exclude(pk="default").count() > 1:
            raise ValueError("Archive clients first: single mode allows one client besides default")
        previous = organization.mode
        if previous == mode:
            return organization
        organization.mode = mode
        organization.save(update_fields=["mode"])
        audit.record(_label(actor), "org.mode", client=None, target_type="organization", target_id=organization.slug,
                     detail={"from": previous, "to": mode})
    return organization
