"""Effective access: site, client and organization grants resolved into per-site roles."""
from .models import Client, ClientMembership, Membership, OrgMembership, Site

ROLE_ORDER = ("viewer", "analyst", "engineer", "operator")
CLIENT_ORDER = ("client_viewer", "mssp_analyst", "client_admin", "mssp_admin")
ACTING_ROLES = frozenset(("analyst", "operator"))  # Site roles that act on evidence: incidents, intelligence approvals.
SITE_ROLE = {"client_admin": "operator", "mssp_admin": "operator", "client_viewer": "viewer", "mssp_analyst": "analyst"}


def _live(user):
    return bool(user and user.is_authenticated and user.is_active)


def _strongest(pairs, order):
    best = {}
    for key, role in pairs:
        if role in order and (key not in best or order.index(role) > order.index(best[key])):
            best[key] = role
    return best


def _site_grants(user):
    """Every (site, site role) the user holds, from site, client and organization grants, in one query."""
    if not _live(user):
        return []
    live = Site.objects.filter(client__archived=False)
    direct = Membership.objects.filter(user=user, site__client__archived=False).values_list("site_id", "role")
    by_client = live.filter(client__clientmembership__user=user).values_list("name", "client__clientmembership__role")
    by_org = live.filter(client__organization__orgmembership__user=user).values_list("name", "client__organization__orgmembership__role")
    rows = direct.union(by_client, by_org, all=True)
    return [(site, SITE_ROLE.get(role, role)) for site, role in rows]


def site_roles(user):
    """Map site slug to effective role in one query; sites of archived clients are excluded."""
    return _strongest(_site_grants(user), ROLE_ORDER)


def acts_on(role_set):
    """Whether a site's role set (from site_role_sets) includes a role that acts on evidence; any one suffices."""
    return bool(role_set & ACTING_ROLES)


def site_role_sets(user):
    """Map site slug to every role the user holds there, in one query: for a check that any one role satisfies
    (an MSSP analyst who is also a site engineer still acts as an analyst). Archived clients are excluded."""
    sets = {}
    for site, role in _site_grants(user):
        if role in ROLE_ORDER:
            sets.setdefault(site, set()).add(role)
    return sets


def client_roles(user):
    """Map client slug to the strongest client_* or mssp_* role; archived clients are excluded."""
    if not _live(user):
        return {}
    live = Client.objects.filter(archived=False)
    direct = live.filter(clientmembership__user=user).values_list("slug", "clientmembership__role")
    by_org = live.filter(organization__orgmembership__user=user).values_list("slug", "organization__orgmembership__role")
    return _strongest(direct.union(by_org, all=True), CLIENT_ORDER)


def visible_clients(user):
    return Client.objects.filter(pk__in=list(client_roles(user)))


def is_portal(user):
    """Whether the user is a portal user: every grant they hold is `client_viewer` (and they hold one), so nothing
    they can reach is theirs to change. Grants on archived clients count: a stronger one there is still held."""
    if not _live(user) or OrgMembership.objects.filter(user=user).exists() or Membership.objects.filter(user=user).exists():
        return False
    return set(ClientMembership.objects.filter(user=user).values_list("role", flat=True)) == {"client_viewer"}


def is_org_admin(user):
    return _live(user) and OrgMembership.objects.filter(user=user, role="mssp_admin").exists()


def org_role(user):
    """The user's strongest organization role (mssp_admin or mssp_analyst), or None."""
    if not _live(user):
        return None
    roles = OrgMembership.objects.filter(user=user).values_list("role", flat=True)
    return _strongest((("org", role) for role in roles), CLIENT_ORDER).get("org")
