"""Clients, their sites and their members. Visibility comes from access.client_roles; invisible is 404."""
from datetime import timedelta

from django.db.models import Count, IntegerField, OuterRef, Subquery, Value
from django.db.models.functions import Coalesce
from django.http import Http404
from django.utils import timezone
from ninja import Query, Router

from .. import access, agentupdate, config, elsewhere, health, room, tenancy
from ..ai import config as ai_config
from ..models import Client, ClientMembership, Finding, Incident, Organization, Site
from .common import forbid, service_errors
from .schemas import AgentUpdatesIn, AgentUpdatesOut, AnyBaitIn, AnyBaitOut, ClientAi, DeceptionIn, DeceptionOut, LlmRepliesIn, LlmRepliesOut, PersonaIn, PersonaOut, ClientIn, HealthEventOut, ClientOut, MemberOut, SiteIn, SiteKeepIn, SiteOut

router = Router(tags=["clients"])
PASSED = ("Test delivered", "Test written")  # channels.probe's sentences for a test that got through.
ADMIN = ("client_admin", "mssp_admin")


def _count(rows, key):
    """A correlated COUNT(*) of `rows` grouped by `key`, 0 when there are none."""
    counted = rows.order_by().values(key).annotate(n=Count("pk")).values("n")
    return Coalesce(Subquery(counted, output_field=IntegerField()), Value(0))


def _clients(user, rows=None):
    # Scope is the visible clients. A visible client means a client or org grant, which covers all of its sites,
    # so counting every site and open finding of that client shows the user nothing outside their scope.
    # Correlated subqueries keep this to one indexed count per client instead of a join over every observation.
    sites = Site.objects.filter(client=OuterRef("pk"))
    open_findings = Finding.objects.filter(evidence__sensor__site__client=OuterRef("pk"), disposition="open")
    open_incidents = Incident.objects.filter(client=OuterRef("pk")).exclude(state="resolved")
    rows = access.visible_clients(user) if rows is None else rows
    return rows.annotate(
        site_count=_count(sites, "client"),
        open_count=_count(open_findings, "evidence__sensor__site__client"),
        incident_count=_count(open_incidents, "client")).order_by("slug")


def _client(user, slug):
    client = _clients(user).filter(pk=slug).first()
    if client is None:
        raise Http404
    return client


def _admin_client(user, slug):
    """Member administration: invisible is 404, visible without an admin role is 403."""
    role = access.client_roles(user).get(slug)
    if role is None:
        raise Http404
    if role not in ADMIN:
        forbid()
    return slug


def _outs(clients):
    """The clients as ClientOut rows. `coverage` is health.coverage_score, as the monitoring routes give it."""
    coverage = health.coverage_of(clients, timezone.now())
    providers = dict(Organization.objects.values_list("pk", "ai_provider"))
    available = {pk: ai_config.available(name) for pk, name in providers.items()}
    return [{"slug": client.slug, "name": client.name, "archived": client.archived,
             "sites": client.site_count, "open_findings": client.open_count, "open_incidents": client.incident_count,
             "coverage": coverage[client.slug], "ai": client.ai, "agent_updates": client.agent_updates,
             "ai_available": available.get(client.organization_id, False)} for client in clients]


def _out(client):
    return _outs([client])[0]


def listing(user):
    """The live clients `user` can see, as ClientOut rows."""
    return _outs(list(_clients(user)))


@router.get("", response=list[ClientOut])
def list_clients(request, archived: bool = False):
    if not archived:
        return listing(request.auth)
    # Archived clients grant nothing, so only the org admin, who can restore them, may list them.
    if not access.is_org_admin(request.auth):
        forbid()
    return _outs(list(_clients(request.auth, Client.objects.filter(archived=True))))


@router.post("", response={201: ClientOut})
def create_client(request, body: ClientIn):
    with service_errors():
        client = tenancy.create_client(request.auth, body.slug, body.name, body.profile and body.profile.model_dump())
    return _out(_client(request.auth, client.slug))


@router.get("/{slug}", response=ClientOut)
def get_client(request, slug: str):
    return _out(_client(request.auth, slug))


@router.get("/{slug}/checklist")
def checklist(request, slug: str):
    """What is left to set up for this client, for the "Finish setting up" list on its page: a saved plan, a
    sensor or agent that reported, a planted canary token, alerts that reach someone, and (install-wide) a passed
    reachability self-test. `done` is true when every item is; `link` is the console page that finishes an item."""
    from ..models import CanaryToken, SelfTest, Sensor
    client = _client(request.auth, slug)
    if not (access.is_org_admin(request.auth) or access.client_roles(request.auth).get(slug) == "client_admin"):
        raise Http404  # As documented: only who can finish the setup sees what is left of it (API-079).
    now = timezone.now()
    deliveries = health.delivery_health([client], now).get(client.slug, [])
    test = SelfTest.objects.exclude(completed=None).order_by("-pk").first()
    path = f"/clients/{client.slug}"
    items = [
        {"id": "plan", "label": "Choose the decoy plan", "done": client.plan is not None, "link": f"{path}/onboard?step=plan"},
        {"id": "sensor", "label": "Deploy an agent or sensor", "link": f"{path}/onboard?step=kit",
         "done": Sensor.objects.filter(site__client=client, retired=False, seen__isnull=False).exists()},
        {"id": "token", "label": "Plant a canary token", "link": f"{path}#canary-tokens",
         "done": CanaryToken.objects.filter(site__client=client, state="active").exists()},
        # Done once a destination has shown it works for this client: a passed test or notices that got through,
        # not merely one that exists (UI-179).
        {"id": "alerts", "label": "Route alerts to someone", "link": f"{path}/destinations",
         "done": any(row["scope"] in ("org", "client") and (row["state"] == "ok" or row["last_probe"] in PASSED)
                      for row in deliveries)},
        {"id": "reachability", "label": "Check that tokens are reachable from the internet",
         "link": "/settings?tab=reachability", "done": bool(test and test.ok)},
    ]
    return {"items": items, "done": all(item["done"] for item in items)}


@router.post("/{slug}/archive", response=ClientOut)
def archive_client(request, slug: str):
    client = _client(request.auth, slug)
    with service_errors():
        client.archived = tenancy.archive_client(request.auth, slug).archived
    return _out(client)


@router.post("/{slug}/unarchive", response=ClientOut)
def unarchive_client(request, slug: str):
    if not access.is_org_admin(request.auth):
        _client(request.auth, slug)  # 404 when invisible, which includes every archived client.
        forbid()
    if not Client.objects.filter(pk=slug).exists():
        raise Http404
    with service_errors():
        tenancy.unarchive_client(request.auth, slug)
    return _out(_client(request.auth, slug))


@router.put("/{slug}/ai", response=ClientAi)
def set_client_ai(request, slug: str, body: ClientAi):
    """The client's AI opt-in: the MSSP admin or the client's admin."""
    _admin_client(request.auth, slug)
    with service_errors():
        return {"state": tenancy.set_client_ai(request.auth, slug, body.state).ai}


def _agent_updates(client):
    return {"on": client.agent_updates, "everywhere": bool(config.value("agents.auto_update")),
            "bundled": agentupdate.bundled()}


@router.get("/{slug}/any-bait", response=AnyBaitOut)
def get_any_bait(request, slug: str):
    """Whether this client's decoys recognise the passwords planted at every client. MSSP roles only: it speaks of
    the others."""
    client = _client(request.auth, slug)
    if access.org_role(request.auth) is None:
        forbid()
    return elsewhere.status(client)


@router.put("/{slug}/any-bait", response=AnyBaitOut)
def set_any_bait(request, slug: str, body: AnyBaitIn):
    """Turn that on or off. MSSP admin only. A password used here then opens an incident here, which says only that it
    was planted at another client, and one at the client it was stolen from."""
    _client(request.auth, slug)
    if not access.is_org_admin(request.auth):
        forbid()
    with service_errors():
        return elsewhere.status(elsewhere.switch(request.auth, slug, body.on))


@router.get("/{slug}/llm-replies", response=LlmRepliesOut)
def get_llm_replies(request, slug: str):
    from .. import replies
    return replies.status(_client(request.auth, slug))


@router.put("/{slug}/llm-replies", response=LlmRepliesOut)
def set_llm_replies(request, slug: str, body: LlmRepliesIn):
    """Let this client's decoys answer with the self-hosted model, or stop them: the MSSP admin or the client's
    admin."""
    from .. import replies
    _admin_client(request.auth, slug)
    with service_errors():
        return replies.status(tenancy.set_llm_replies(request.auth, slug, body.on))


def _deception(client):
    from .. import trails
    return {"trails": client.trails, "maze": client.maze, "leads": trails.shown(client)}


@router.get("/{slug}/deception", response=DeceptionOut)
def get_deception(request, slug: str):
    """Whether this client's decoys lead to one another, and where; whether its web decoys go on without an end."""
    return _deception(_client(request.auth, slug))


@router.put("/{slug}/deception", response=DeceptionOut)
def set_deception(request, slug: str, body: DeceptionIn):
    """Switch trails, or the endless pages: the MSSP admin or the client's admin."""
    _admin_client(request.auth, slug)
    with service_errors():
        return _deception(tenancy.set_deception(request.auth, slug, body.trails, body.maze))


def _persona(client):
    from .. import persona
    from ..models import Sensor
    sensors = Sensor.objects.filter(site__client=client).order_by("name")
    return {"domain": persona.domain_of(client), "domain_set": bool(client.persona_domain),
            "domain_generic": persona.domain_of(client) in persona.GENERIC,
            "sensors": [{"sensor": row.name, "persona": persona.reported(row)} for row in sensors]}


@router.get("/{slug}/persona", response=PersonaOut)
def get_persona(request, slug: str):
    return _persona(_client(request.auth, slug))


@router.put("/{slug}/persona", response=PersonaOut)
def set_persona(request, slug: str, body: PersonaIn):
    """Set the NetBIOS domain this client's decoys claim, or draw new personas: the MSSP admin or the client's
    admin."""
    _admin_client(request.auth, slug)
    with service_errors():
        return _persona(tenancy.set_persona(request.auth, slug, body.domain, body.reroll))


@router.get("/{slug}/agent-updates", response=AgentUpdatesOut)
def get_agent_updates(request, slug: str):
    return _agent_updates(_client(request.auth, slug))


@router.put("/{slug}/agent-updates", response=AgentUpdatesOut)
def set_agent_updates(request, slug: str, body: AgentUpdatesIn):
    """Pause or resume automatic agent updates for this client: the MSSP admin or the client's admin."""
    _admin_client(request.auth, slug)
    with service_errors():
        return _agent_updates(tenancy.set_agent_updates(request.auth, slug, body.on))


@router.get("/{slug}/health-history", response=list[HealthEventOut])
def health_history(request, slug: str, days: int = Query(7, ge=1, le=90), subject: str | None = None):
    """The client's health changes, newest first: at most 500 from the last `days` (1 to 90). `subject` narrows it
    to one sensor (with its decoys) or one destination."""
    from .. import healthlog

    _client(request.auth, slug)
    since = timezone.now() - timedelta(days=days)  # 1 to 90, else 422 like every other range (API-442)
    return healthlog.history(slug, since, subject)


@router.get("/{slug}/sites", response=list[SiteOut])
def list_sites(request, slug: str):
    return room.of_client(_client(request.auth, slug), timezone.now())


@router.post("/{slug}/sites", response={201: SiteOut})
def create_site(request, slug: str, body: SiteIn):
    _client(request.auth, slug)
    with service_errors():
        site = tenancy.create_site(request.auth, slug, body.slug)
    return next(row for row in room.of_client(site.client, timezone.now()) if row["name"] == site.name)


@router.put("/{slug}/sites/{name}/keep", response=SiteOut)
def keep_site(request, slug: str, name: str, body: SiteKeepIn):
    """Keep the site's hits for `keep_days` days (1 to 3650), or, with null, until the site is full. MSSP admin;
    audited. The worker drops older ones within a minute."""
    client = _client(request.auth, slug)
    if not Site.objects.filter(pk=name, client=client).exists():
        raise Http404
    with service_errors():
        room.set_keep(request.auth, name, body.keep_days)
    return next(row for row in room.of_client(client, timezone.now()) if row["name"] == name)


@router.get("/{slug}/members", response=list[MemberOut])
def list_members(request, slug: str):
    rows = ClientMembership.objects.filter(client_id=_admin_client(request.auth, slug)).select_related("user")
    return [{"username": row.user.get_username(), "role": row.role} for row in rows.order_by("user__username")]


@router.delete("/{slug}/members/{username}", response={204: None})
def remove_member(request, slug: str, username: str):
    _admin_client(request.auth, slug)
    # Unknown users and non-members are the same 404, so this route cannot enumerate usernames.
    row = ClientMembership.objects.filter(client_id=slug, user__username=username).select_related("user").first()
    if row is None:
        raise Http404
    with service_errors():
        tenancy.revoke(request.auth, row.user, client=slug)
    return None
