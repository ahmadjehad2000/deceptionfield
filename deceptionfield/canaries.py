"""Canary tokens: a URL or hostname planted where no agent can go. Following or resolving one raises a finding.

Honey cloud credentials and honey identities (tripwires.LOG_KINDS) are tokens too: their hits are events a cloud
connector reads from the provider's log, or a forwarder posts, each with the provider's event id so that no event
is ever counted twice.

A token's `ident` is not a credential; anyone who sees it can trigger the token, which is the point. Its states
and their moves are TRANSITIONS; `disabled_at` is stamped on disable and cleared on enable, and every move is
audited. Disabling a token also withdraws its decoy file (`place`), and enabling it does not put the file back. Audit details never carry the label, which is the operator's note on where the token is planted.
"""
import base64
import json
import logging
import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Prefetch
from django.utils import timezone

from . import aitraps, audit, decoys, deploykit, incidents, onboarding, services, tenancy, tripwires
from .models import CanaryEvent, CanaryHit, CanaryToken, Client, Finding, Observation, Revision, Sensor, Site
from . import config

log = logging.getLogger(__name__)

KINDS = tripwires.KINDS
RESPONSES = ("gif", "notfound")  # URL tokens only; DNS tokens have none ("").
STATES = ("active", "disabled")
EVENTS = ("disable", "enable")
# The only legal moves: (state, event) -> new state. Anything else is a ValueError (the API's 422).
TRANSITIONS = {("active", "disable"): "disabled", ("disabled", "enable"): "active"}
LABEL_MAX = 80
RECENT = 5  # Hits shown with each token.
NO_ZONE = "DNS tokens need a delegated zone (DF_CANARY_DNS_ZONE)"
NO_BASE = "Set DF_CANARY_BASE_URL or public_url first: a decoy file names the address its tripwire is reached at"
WINDOW = timedelta(seconds=60)  # The rate cap: later hits from the same source inside a hit's window fold into it.
LISTENERS = {"url": "canary-url", "dns": "canary-dns", "aws_key": "cloud-aws", "azure_app": "cloud-azure",
             "gcp_key": "cloud-gcp", "gcp_secret": "cloud-gcp", "gcp_bucket": "cloud-gcp",
             "entra_user": "identity-entra", "ad_user": "identity-ad",
             "mcp_server": "ai-mcp", "llm_key": "ai-llm", "ai_doc": "ai-doc", "agent_card": "ai-card",
             **{kind: "token-" + kind.replace("_", "-") for kind in tripwires.FILE_KINDS}, "web_trap": "web-trap"}
# A URL hit's source is the socket peer, perhaps a proxy, and so is an AI-agent tripwire's; a DNS hit's is always
# the querying resolver; a log hit's is the caller address the provider or the domain controller wrote down.
TOPOLOGY = {"url": "unknown", "dns": "intermediary", **dict.fromkeys(tripwires.CLOUD_KINDS, "cloud-log"),
            **dict.fromkeys(tripwires.IDENTITY_KINDS, "identity-log"),
            **dict.fromkeys(tripwires.AI_KINDS, "unknown"),
            **dict.fromkeys((*tripwires.BEACON_URL_KINDS, "kubeconfig"), "unknown"),
            **dict.fromkeys(tripwires.BEACON_DNS_KINDS, "intermediary"), "email": "intermediary",
            "web_trap": "unknown"}  # The address the application saw: perhaps its own proxy's.
# The family a URL or DNS hit came through, and the kinds a hit through it may belong to.
VIA = {"url": ("url", *tripwires.BEACON_URL_KINDS), "dns": ("dns", *tripwires.BEACON_DNS_KINDS)}
EVENT_ID_MAX = 200
EVENT_KEEP = timedelta(days=8)  # How long a counted event id is remembered; no reader looks back so far.
IN_USE = "This identifier is already a tripwire"
PROVENANCE = "canary-token"
SENSOR_GROUP = "canary"  # The group of a site's stand-in sensor for its tokens (token_sensor).
# Link-preview fetchers by user agent (case-insensitive substring) -> the service. A preview is labelled, never
# suppressed: it means someone pasted the token into that service. Outlook SafeLinks has no stable user agent of its
# own, so it is not matched; its fetches look like any other client.
LINK_PREVIEWS = (
    ("Slackbot-LinkExpanding", "Slack"),
    ("Slack-ImgProxy", "Slack"),
    ("SkypeUriPreview", "Microsoft Teams"),
    ("MicrosoftPreview", "Microsoft Outlook or Teams"),
    ("Discordbot", "Discord"),
    ("TelegramBot", "Telegram"),
    ("WhatsApp/", "WhatsApp"),  # The preview fetcher's "WhatsApp/<version>"; not pages naming WhatsApp.
    ("facebookexternalhit", "Facebook"),
    ("Twitterbot", "X"),
    ("LinkedInBot", "LinkedIn"),
    ("Mattermost-Bot", "Mattermost"),
)
KIND_NAMES = {"url": "URL token", "dns": "DNS token", "aws_key": "Honey AWS key",
              "azure_app": "Honey Azure application", "gcp_key": "Honey GCP service account",
              "gcp_secret": "Bait secret (Google Cloud)", "gcp_bucket": "Bait bucket (Google Cloud)",
              "entra_user": "Honey Entra user", "ad_user": "Honey AD account", "mcp_server": "Decoy MCP server",
              "llm_key": "Honey LLM API key", "ai_doc": "Canary document", "agent_card": "Decoy agent card",
              "word_doc": "Word document", "excel_doc": "Excel workbook", "pdf_doc": "PDF document",
              "web_clone": "Cloned-site script", "qr_code": "QR code", "win_folder": "Windows folder",
              "sens_cmd": "Sensitive command", "wireguard": "WireGuard config", "sql_dump": "MySQL dump",
              "kubeconfig": "Kubeconfig", "email": "Email address", "web_trap": "Web app trap"}
# The file tokens that need the DNS zone: they call home through it.
ZONE_KINDS = (*tripwires.BEACON_DNS_KINDS, "email")
# Fetchers that act for an AI agent or a script, by user agent (case-insensitive substring). Checked before the
# browser test, since several of them also say "Mozilla".
AGENT_FETCHERS = ("ChatGPT-User", "GPTBot",
                  "OAI-SearchBot", "PerplexityBot", "Perplexity-User", "Google-Extended", "GoogleAgent",
                  "MistralAI-User", "cohere-ai", "Meta-ExternalAgent", "Bytespider", "Amazonbot", "langchain",
                  "llama-index", "python-requests", "python-httpx", "python-urllib", "aiohttp", "curl/", "Wget/",
                  "node-fetch", "undici", "axios", "Go-http-client", "okhttp", "HeadlessChrome")
READERS = ("agent", "browser", "preview", "unknown")


def preview_service(user_agent):
    """The link-preview service whose fetcher sent `user_agent`, or None for anything else."""
    agent = (user_agent or "").lower()
    return next((service for pattern, service in LINK_PREVIEWS if pattern.lower() in agent), None)


def reader_class(user_agent):
    """Who a user agent says is reading, one of READERS: a link-preview service (`preview`), a known agent
    fetcher or HTTP library (`agent`), a browser, or `unknown`. The client chooses its user agent: a label for
    the analyst, never a reason to drop a hit."""
    if preview_service(user_agent):
        return "preview"
    agent = (user_agent or "").lower()
    if any(pattern.lower() in agent for pattern in AGENT_FETCHERS):
        return "agent"
    return "browser" if "mozilla/" in agent else "unknown"


def base_url(client=None):
    """The configured base of the URLs lures point at: the `client`'s own address, else DF_CANARY_BASE_URL, else
    `public_url`; None while none is set. Text that is planted or served to a caller is built from this alone, never
    from a request's Host."""
    own = Client.objects.filter(pk=client).values_list("canary_base", flat=True).first() if client else ""
    return own or config.value("canary.base_url") or config.value("public_url") or None


def new_ident():
    """26 lower-case base32 characters from 128 random bits."""
    return base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=").lower()


def _detail(row):
    return {"token": row.pk, "kind": row.kind, "site": row.site_id}


def _response(kind, response):
    if kind == "url":
        response = "gif" if response is None else response
        if response not in RESPONSES:
            raise ValueError("A URL token answers with gif or notfound")
        return response
    if kind == "dns":
        if response is not None:
            raise ValueError("A DNS token has no response")
        if not settings.CANARY_DNS_ZONE:
            raise ValueError(NO_ZONE)
        return ""
    if kind in tripwires.LOG_KINDS + tripwires.AI_KINDS + tripwires.FILE_KINDS + tripwires.WEB_KINDS:
        if response is not None:
            raise ValueError("Only a URL token has a response")
        if kind in ZONE_KINDS and not settings.CANARY_DNS_ZONE:
            raise ValueError(f"A {KIND_NAMES[kind]} token needs a delegated zone (DF_CANARY_DNS_ZONE)")
        return ""
    raise ValueError(f"Token kind must be one of {', '.join(KINDS)}")


def _plan(kind, match, secret, tenant, form, expected=None):
    """(match, lure) of a new token: tripwires.plan, or aitraps.plan for an AI-agent kind."""
    if kind not in tripwires.AI_KINDS:
        if form is not None:
            raise ValueError("Only a canary document has a form")
        return tripwires.plan(kind, match, secret, tenant, expected)
    if match is not None or secret is not None or tenant is not None or expected:
        raise ValueError("An AI-agent tripwire has no match, secret or tenant")
    return "", aitraps.plan(kind, form)


def create(actor, client_slug, site, kind, label, response=None, match=None, secret=None, tenant=None, form=None,
           expected=None):
    """A new active token on a site of the client; client admin or MSSP admin. ValueError on a refusal.

    A log kind takes its `match`, the bait `secret` (an AWS key must have one) and, for an Azure application, the
    `tenant`: tripwires.plan. A match another token of the kind already has, of any client, is refused. An
    AI-agent kind takes none of them, and a canary document its `form`: aitraps.plan."""
    label = label.strip() if isinstance(label, str) else ""
    if not 1 <= len(label) <= LABEL_MAX:
        raise ValueError(f"The label must be 1 to {LABEL_MAX} characters")
    response = _response(kind, response)
    key, lure = _plan(kind, match, secret, tenant, form, expected)
    with transaction.atomic():
        client = tenancy._authorized_client(actor, client_slug)
        row_site = Site.objects.filter(pk=site, client=client).first()
        if row_site is None:
            raise ValueError("Unknown site for this client")
        if kind == "gcp_secret":
            from .cloud import unread_project
            if project := unread_project(client.pk, key):
                raise ValueError(f"No Google connector of this client reads the project {project}, so nobody would see "
                                 "this secret read")
        try:
            with transaction.atomic():
                row = CanaryToken.objects.create(site=row_site, kind=kind, label=label, ident=new_ident(),
                                                 response=response, match=key, lure=lure,
                                                 created_by=tenancy._label(actor))
        except IntegrityError as error:
            if "canarytoken_match_unique" not in str(error):
                raise
            raise ValueError(IN_USE) from None
        audit.record(tenancy._label(actor), "canary.create", client=client, target_type="canary", target_id=row.pk,
                     detail=_detail(row))
    return row


def move(actor, token_id, event):
    """Apply `event` to the token under a row lock, stamp and audit it; ValueError if the table forbids it.

    CanaryToken.DoesNotExist for an unknown id; PermissionError unless the actor administers its client.
    Disabling an AI-agent token whose lure was placed as a decoy file (`place`) takes the file out of the saved
    plan and out of the desired manifest of every live sensor that has it, in the same transaction.
    """
    with transaction.atomic():
        row = CanaryToken.objects.select_for_update(of=("self",)).select_related("site__client").get(pk=token_id)
        client = tenancy._authorized_client(actor, row.site.client)
        to = TRANSITIONS.get((row.state, event))
        if to is None:
            raise ValueError(f"Cannot {event} a token that is {row.state}")
        row.state = to
        row.disabled_at = timezone.now() if to == "disabled" else None
        row.save(update_fields=["state", "disabled_at"])
        audit.record(tenancy._label(actor), f"canary.{event}", client=client, target_type="canary",
                     target_id=row.pk, detail=_detail(row))
        if to == "disabled" and file_name(row):
            item = decoys.token_item_id(row.ident)
            onboarding.remove_item(actor, client.slug, item)
            deploykit.withdraw_item(client, item, tenancy._label(actor))
    return row


def trigger(token, base_url):
    """What to plant: `<base>/c/<ident>` for URL tokens, `<ident>.<zone>` for DNS, the URL an AI-agent lure points
    at (aitraps.trigger); None for DNS without a zone and for the log kinds, whose `lure` says what to plant."""
    if token.kind == "url":
        return f"{base_url.rstrip('/')}/c/{token.ident}"
    if token.kind in tripwires.AI_KINDS:
        return aitraps.trigger(token.kind, token.lure, token.ident, base_url)
    if token.kind in tripwires.BEACON_URL_KINDS:
        return f"{base_url.rstrip('/')}/c/{token.ident}"
    if token.kind == "kubeconfig":
        return f"{base_url.rstrip('/')}/k/{token.ident}"
    if token.kind == "web_trap":
        return web_url(token, base_url)
    zone = settings.CANARY_DNS_ZONE
    if token.kind == "email":
        return f"{token.ident}@{zone}" if zone else None
    if token.kind not in ("dns", *tripwires.BEACON_DNS_KINDS):
        return None
    return f"{token.ident}.{zone}" if zone else None


def ingest_url(token, base_url):
    """Where a forwarder posts the token's events (canaryhttp.event)."""
    return f"{base_url.rstrip('/')}/t/{token.ident}/event"


def web_url(token, base_url):
    """Where a web app trap's SDK posts its events (canaryhttp.web)."""
    return f"{base_url.rstrip('/')}/w/{token.ident}/event"


def lure(token, base_url):
    """What to plant for a log kind, as text fields: the stored lure (bait secrets included, on purpose), `plant`
    (the text ready to copy), `note` (the bait label, when there is a secret) and, for an AD account,
    `ingest_url`. For an AI-agent kind, aitraps.shown. Empty for URL and DNS tokens."""
    if token.kind in tripwires.AI_KINDS:
        return aitraps.shown(token.kind, token.lure, token.ident, base_url)
    if token.kind in tripwires.FILE_KINDS:
        from . import tokenfiles
        return tokenfiles.shown(token)
    if token.kind == "web_trap":
        # The SDK's settings, its key with them: the key lets the application report, and only for this token.
        lure, url = token.lure, web_url(token, base_url)
        plant = (f"DF_WEB_TRAP_URL={url}\nDF_WEB_TRAP_KEY={lure['key']}\n"
                 f"DF_WEB_TRAP_ROUTES={','.join(lure['routes'])}\n"
                 f"DF_WEB_TRAP_COOKIE={lure['cookie']}={lure['cookie_value']}\nDF_WEB_TRAP_FIELD={lure['field']}\n")
        return {**lure, "routes": ",".join(lure["routes"]), "ingest_url": url, "plant": plant,
                "note": "The key signs the application's reports: keep it with the application's other secrets."}
    if token.kind not in tripwires.LOG_KINDS:
        return {}
    shown = {**token.lure, "plant": tripwires.plant(token.kind, token.lure)}
    shown.pop("key", None)  # An AD token's signing key is no bait: it leaves only inside the forwarder script.
    shown.pop("expected", None)
    if token.lure.get("expected"):
        shown["expected"] = ", ".join(token.lure["expected"])
    if tripwires.SECRET_FIELD.get(token.kind) in token.lure:
        shown["note"] = tripwires.BAIT_NOTE
    if token.kind == "ad_user":
        shown["ingest_url"] = ingest_url(token, base_url)
    return shown


def place(actor, token_id, sensors=None, groups=None, location=None):
    """Add the token's lure to its client's decoy plan as an endpoint decoy file (decoys.TOKEN_FILES, or a cloud
    credential's own file: tripwires.key_file) and return the item; client admin or MSSP admin. Opening the file then
    raises a finding, as using the key does. `sensors` and `groups` are the agents it goes on, every one without them;
    `location` is the folder, the kind's own without it: `documents`, or the `shared` one an agent was installed with.
    ValueError (NO_BASE) while no base URL is configured for a lure that needs one, for a token whose lure is not a
    file, a disabled one, or a plan that cannot take it (onboarding.add_item). The item carries its text, so agents
    place it unchanged.

    Agents that placed the plan's files before now get this one too (deploykit.place_item); the rest get it with
    the plan. Under the token's row lock, as `move` is, so a disable cannot fall between the check and the plan."""
    with transaction.atomic():
        row = CanaryToken.objects.select_for_update(of=("self",)).select_related("site").get(pk=token_id)
        if file_name(row) is None:
            raise ValueError("This tripwire's lure is not a file")
        own, base = tripwires.key_file(row.kind, row.lure or {}), base_url(row.site.client_id)
        if own is None and not base:
            raise ValueError(NO_BASE)
        item = decoys.key_item(*own, row.ident, tripwires.plant(row.kind, row.lure)) if own else \
            aitraps.decoy_file(row.kind, row.lure, row.ident, base)
        item |= {key: value for key, value in (("sensors", sensors), ("groups", groups), ("location", location)) if value}
        if row.state != "active":
            raise ValueError("Enable the tripwire before placing its file")
        client = onboarding.add_item(actor, row.site.client_id, item)
        deploykit.place_item(client, item, tenancy._label(actor))
    return item


def _raised(observation):
    """The finding the observation raised and that finding's incident, as ids; None for each when there is none."""
    try:
        finding = observation.finding
    except Finding.DoesNotExist:
        return {"finding": None, "incident": None}
    return {"finding": finding.pk, "incident": finding.incident_id}


def file_name(token):
    """The file name `place` would give the token's lure on an agent; None when it is not a file."""
    own = tripwires.key_file(token.kind, token.lure or {})
    if own:
        return own[1]
    entry = aitraps._entry(token.kind, token.lure) if token.kind in tripwires.AI_KINDS else None
    return decoys.TOKEN_FILES[entry][2] if entry in decoys.TOKEN_FILES else None


def _planned(client_slug):
    """The ids of the items in the client's saved plan."""
    plan = Client.objects.filter(pk=client_slug).values_list("plan", flat=True).first() or []
    return {item.get("id") for item in plan if isinstance(item, dict)}


def out(token, base_url, planned=None):
    """One token as the API shows it, with its newest hits (prefetched as `recent_hits` by `listing`)."""
    if planned is None:
        planned = _planned(token.site.client_id)
    recent = getattr(token, "recent_hits", None)
    if recent is None:
        recent = _recent(CanaryHit.objects.filter(token=token))
    return {"id": token.pk, "site": token.site_id, "kind": token.kind, "label": token.label,
            "response": token.response, "state": token.state, "trigger": trigger(token, base_url),
            "match": token.match, "lure": lure(token, base_url), "warning": tripwires.warning(token.kind, token.lure or {}), "file": file_name(token),
            "placed": decoys.token_item_id(token.ident) in planned,
            "created": token.created, "disabled_at": token.disabled_at, "hits": token.hits,
            "last_hit": token.last_hit,
            "recent": [{"at": hit.at, "source": hit.source, "folded": hit.folded, "preview": hit.preview,
                        **_raised(hit.observation)} for hit in recent]}


def _recent(hits):
    return hits.select_related("observation__finding").order_by("-at", "-pk")[:RECENT]


def listing(client_slug, base_url):
    """The client's tokens, newest first, and the DNS zone in use (None when DNS tokens cannot be made)."""
    tokens = CanaryToken.objects.filter(site__client_id=client_slug).order_by("-created", "-pk").prefetch_related(
        Prefetch("canaryhit_set", queryset=_recent(CanaryHit.objects.all()), to_attr="recent_hits"))
    planned = _planned(client_slug)
    return {"dns_zone": settings.CANARY_DNS_ZONE, "items": [out(token, base_url, planned) for token in tokens]}


def token_sensor(site):
    """The site's synthetic sensor that canary observations belong to, and its one revision (made on first use).

    It is retired and its credential starts with "!", so it has no operations, never enrols and never reports.
    """
    name = "canary-" + services.digest(site.pk)[:24]
    sensor, _ = Sensor.objects.get_or_create(name=name, site=site, defaults={
        "retired": True, "credential": "!" + name, "group": SENSOR_GROUP})
    manifest = {"site": site.pk, "sensor": name, "listeners": [], "placements": [], "provenance": PROVENANCE}
    revision, _ = Revision.objects.get_or_create(sensor=sensor, digest=services.digest(json.dumps(
        manifest, sort_keys=True)), defaults={"manifest": manifest, "actor": "canary tokens"})
    return sensor, revision


def record(ident, kind, source, detail, preview=None, at=None, event_id=None, outcome=None, exception=""):
    """Record one trigger of the `kind` token `ident` from `source`; the hit it was recorded or folded into.

    None, with nothing written, for an unknown ident, another kind, or a disabled token.
    The first hit from a source in a WINDOW becomes an observation (through services.admit, so findings and
    deliveries follow) and a CanaryHit; later ones from that source only add to that hit's `folded`. Every hit counts in the token's `hits`.
    `at` defaults to the clock read under the token lock, so recorded times follow the lock order.
    `preview` (the link-preview service) defaults, for a URL hit, to preview_service of the detail's user agent.

    An AI-agent hit (tripwires.AI_KINDS) names its `outcome` and, like a URL hit, has no event id.
    A log hit carries `event_id`, the provider's id of the event: an id already counted for the token returns None
    and writes nothing, however often the event is read or posted again. `outcome` is what happened, one of the kind's
    tripwires.OUTCOMES (default: the first); hits fold only into a hit of the same outcome.
    """
    outcomes = tripwires.OUTCOMES.get(kind, ())
    outcome = outcome or (outcomes[0] if outcomes else None)
    if outcome not in outcomes or (event_id is None) != (kind in tripwires.DIRECT_KINDS) or (
            kind in tripwires.BEACON_URL_KINDS + tripwires.BEACON_DNS_KINDS):  # These come in as "url" or "dns".
        raise ValueError("Not a hit of this token kind")
    if event_id is not None and not (isinstance(event_id, str) and 1 <= len(event_id) <= EVENT_ID_MAX):
        raise ValueError("A log hit names its event")
    if preview is None:
        preview = (preview_service(detail.get("user_agent")) if kind == "url" else None) or ""
    via = kind
    # `exception` is why this hit is no surprise (an expected caller): it is kept, and raises no finding.
    with transaction.atomic():
        # Lock order: the token row, then its site, then the site's client (both in admit).
        # move() takes only the token row, and ingest() and retention take site then client: no cycle.
        # The state is read from the row as locked: a hit racing a disable lands before it or not at all.
        row = CanaryToken.objects.select_for_update(of=("self",)).filter(ident=ident).first()
        if row is None or row.kind not in VIA.get(kind, (kind,)) or row.state != "active":
            return None
        if row.kind != kind:  # A file token hit through the URL or DNS path: its own kind and outcome from here.
            via, kind = kind, row.kind
            outcome = tripwires.OUTCOMES[kind][0]
        at = at or timezone.now()
        if event_id is not None:
            # Under the token lock, so the same event read twice at once is still counted once.
            _, new = CanaryEvent.objects.get_or_create(token=row, event_id=event_id)
            if not new:
                return None
        # Folded only into a hit from the same source: another address inside the window is another attacker, with
        # its own observation, incident and blocklist entry (OPS-091).
        if not exception and via != "dns" and source != tripwires.UNKNOWN_SOURCE:
            exception = incidents.expected_exception(row.site, source, at)
        same = CanaryHit.objects.filter(token=row, at__gt=at - WINDOW, observation__outcome=outcome, source=source,
                                        observation__exception=exception)
        # Who a provider's log names: another account within the window is another attacker as well.
        caller = str(detail.get("principal") or detail.get("workstation") or "")
        if caller:
            same = same.filter(detail__contains={"principal" if detail.get("principal") else "workstation": caller})
        hit = same.order_by("-at", "-pk").first()
        if hit is not None:
            hit.folded += 1
            hit.save(update_fields=["folded"])
        else:
            site = Site.objects.select_for_update().get(pk=row.site_id)
            sensor, revision = token_sensor(site)
            event = uuid.uuid4()
            action = (detail.get("method", "GET") if kind == "url" else "query" if kind == "dns"
                      else tripwires.ACTIONS.get(outcome) or ("query" if via == "dns" else detail.get("method", "GET")))
            candidate = Observation(
                sensor=sensor, event_id=event, revision=revision, observed=at, listener=LISTENERS[kind], peer=source,
                peer_topology=TOPOLOGY[kind], placement=row.ident, action=action, outcome=outcome,
                exception=exception, provenance=PROVENANCE)
            candidate.caller = caller  # For incidents.source_of, where the log names no address.
            saved = services.admit(sensor, {event: candidate})
            if len(saved) != 1:  # A fresh event id under the site lock is always new.
                raise RuntimeError("A canary observation was not admitted")
            hit = CanaryHit.objects.create(token=row, observation=saved[0], at=at, source=source, detail=detail,
                                           preview=preview[:40])
        row.hits += 1
        row.last_hit = max(row.last_hit, at) if row.last_hit else at
        row.save(update_fields=["hits", "last_hit"])
    return hit


def forget_events(now):
    """Drop the event ids counted more than EVENT_KEEP ago; how many went."""
    return CanaryEvent.objects.filter(seen__lt=now - EVENT_KEEP).delete()[0]


def evidence(obs):
    """The token and hit behind a canary observation, as the evidence page and handoff packet show them; else None.

    `detail` is the hit's stored allowlist (never cookies, Authorization or query values); `folded` counts the
    later hits inside its WINDOW; `preview` is the link-preview service that fetched it, or None.
    """
    if obs.provenance != PROVENANCE:
        return None
    hit = CanaryHit.objects.select_related("token").filter(observation=obs).first()
    if hit is None:
        return None
    return {"label": hit.token.label, "kind": hit.token.kind, "site": hit.token.site_id, "detail": hit.detail,
            "folded": hit.folded, "preview": hit.preview or None}


def token_of(obs) -> dict | None:
    """{label, kind} of the token behind an observation, and for a bait secret or bucket who read it, how and what: the canary token it triggered, or the honey account whose
    planted password it used (`honey:<kind>:<id>`, services.honey_passwords); None for any other. The label is the
    one its owner gave it, never text the source sent."""
    match = str(((obs.detail or {}).get("credential") or {}).get("match", "")) if isinstance(obs.detail, dict) else ""
    if obs.provenance == PROVENANCE:
        rows = CanaryToken.objects.filter(ident=obs.placement)
    elif match.startswith("honey:") and match.rpartition(":")[2].isdigit():
        rows = CanaryToken.objects.filter(pk=int(match.rpartition(":")[2]))
    else:
        return None
    found = rows.values("label", "kind").first()
    if found and found["kind"] in tripwires.BAIT_KINDS and obs.provenance == PROVENANCE:
        detail = CanaryHit.objects.filter(observation=obs).values_list("detail", flat=True).first() or {}
        found |= {name: detail[field] for name, field in (("caller", "principal"), ("did", "method"),
                                                          ("resource", "resource")) if detail.get(field)}
    return found


def _text(value):
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{name}: {item}" for name, item in value.items())
    return str(value)


def detail_rows(detail):
    """The hit's detail as (name, text) rows for the evidence page; empty values are left out."""
    rows = []
    for name, value in detail.items():
        if name == "headers":
            rows += [(header, _text(text)) for header, text in value.items() if text]
        elif value not in ("", [], {}, None):
            rows.append((name.replace("_", " ").capitalize(), _text(value)))
    return rows
