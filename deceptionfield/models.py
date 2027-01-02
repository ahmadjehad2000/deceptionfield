import uuid

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.fields.json import KeyTransform
from django.utils import timezone

from .ai import AI_STATES, CALL_OUTCOMES
from .ai.summaries import SUMMARY_REASONS, SUMMARY_STATES, WITH_BODY
from .cloud import CONNECTOR_REASONS, CONNECTOR_STATES, CONNECTOR_TYPES
from .deliveries import STATES as DELIVERY_STATES
from .notify import MODES, NOTICE_EVENTS, NOTICE_TYPES
from .psa import TICKET_STATES
from .reports import REPORT_REASONS, REPORT_STATES
from .rules import SEVERITIES
from .states import EVENTS, RESOLVE_REASONS, SOURCE_KINDS, STATES
from .tripwires import (AI_DOC_FORMS, AI_KINDS, DIRECT_KINDS, FILE_KINDS, KINDS as TOKEN_KINDS, LOG_KINDS, MATCH,
                        URL_KINDS, WEB_KINDS)
from .usage import USAGE_STATES
from . import config


class Organization(models.Model):
    slug = models.SlugField(primary_key=True)
    name = models.CharField(max_length=120)
    mode = models.CharField(max_length=8, choices=[("single", "Single"), ("mssp", "MSSP")], default="single")
    branding = models.JSONField(default=dict)
    alert_channel = models.JSONField(null=True)
    ai_provider = models.CharField(max_length=50, default="none")  # A host `[ai.<name>]` profile, or none.
    setup_completed = models.DateTimeField(null=True)
    setup_code_digest = models.CharField(max_length=64, blank=True)
    setup_code_expires = models.DateTimeField(null=True)


def _persona_seed():
    from .persona import new_seed
    return new_seed()


class Client(models.Model):
    slug = models.SlugField(primary_key=True)
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    name = models.CharField(max_length=120)
    profile = models.JSONField(default=dict)
    plan = models.JSONField(null=True)  # Saved decoy plan; null means the template applies.
    quota = models.PositiveBigIntegerField(default=1_000_000)
    created = models.DateTimeField(default=timezone.now)
    archived = models.BooleanField(default=False)
    # The client's AI opt-in: ai.AI_TRANSITIONS, moved only by tenancy.set_client_ai.
    ai = models.CharField(max_length=3, default="off")
    # Who gets the monthly report by email (reports.mail): at most REPORT_RECIPIENTS addresses; empty sends none.
    report_recipients = models.JSONField(default=list)
    # Whether this client's agents follow the manager's version (agentupdate.py); off pauses updates.
    agent_updates = models.BooleanField(default=True)
    llm_replies = models.BooleanField(default=True)  # Decoys may answer with the self-hosted model (replies.py).
    # Its decoys recognise the passwords planted at every client, not only its own (elsewhere.py).
    any_bait = models.BooleanField(default=False)
    # What lies in one of its decoys leads to the next (trails.py); since when it did first.
    trails = models.BooleanField(default=False, db_default=False)
    trails_since = models.DateTimeField(null=True, blank=True)
    # Its web decoys go on without an end, to cost a machine time (listener/maze.go).
    maze = models.BooleanField(default=False, db_default=False)
    # Where this client's canary links point; empty: where every client's do (canaries.base_url).
    canary_base = models.CharField(max_length=200, blank=True, default="", db_default="")  # 0.2.5 can still add clients.
    # Seeds the persona of each of the client's sensors (persona.py); a reroll replaces it.
    persona_seed = models.CharField(max_length=16, default=_persona_seed)
    # The NetBIOS domain its decoys claim; empty derives one from the name.
    persona_domain = models.CharField(max_length=15, blank=True, default="")

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(ai__in=AI_STATES), name="client_ai_state")]


class AiCall(models.Model):
    """One call to an AI provider for a client (ai.ask), or one refused for the daily budget (`budget`): the
    record the budget counts and the usage export sums. Never the input, the answer or a key."""
    client = models.ForeignKey(Client, on_delete=models.PROTECT)
    purpose = models.SlugField(max_length=32)
    provider = models.CharField(max_length=50)  # The host profile's name.
    model = models.CharField(max_length=200)
    tokens_in = models.PositiveIntegerField(default=0)
    tokens_out = models.PositiveIntegerField(default=0)
    outcome = models.CharField(max_length=8)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(outcome__in=CALL_OUTCOMES), name="aicall_outcome")]
        indexes = [models.Index(fields=["client", "at"], name="df_aicall_client_at")]


class AppendOnlyQuerySet(models.QuerySet):
    def delete(self):
        raise ValueError("Audit events are append-only")

    def update(self, **kwargs):
        raise ValueError("Audit events are append-only")


class AuditEvent(models.Model):
    """Append-only; a PostgreSQL trigger rejects UPDATE and DELETE."""
    at = models.DateTimeField(default=timezone.now, db_index=True)
    actor = models.CharField(max_length=150)
    action = models.SlugField(max_length=64)
    client = models.ForeignKey(Client, null=True, on_delete=models.PROTECT)
    target_type = models.SlugField(max_length=40)
    target_id = models.CharField(max_length=120)
    detail = models.JSONField(default=dict)

    objects = AppendOnlyQuerySet.as_manager()

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("Audit events are append-only")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("Audit events are append-only")


class OrgMembership(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=[("mssp_admin", "MSSP admin"), ("mssp_analyst", "MSSP analyst")])

    class Meta:
        unique_together = ("organization", "user")


class ClientMembership(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=[("client_admin", "Client admin"), ("client_viewer", "Client viewer")])

    class Meta:
        unique_together = ("client", "user")


class Invitation(models.Model):
    """A one-time grant of one client role. Only the digest of the token is stored."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=[("client_admin", "Client admin"), ("client_viewer", "Client viewer")])
    digest = models.CharField(max_length=64, unique=True)
    invited_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    created = models.DateTimeField(default=timezone.now)
    expires = models.DateTimeField()
    accepted = models.DateTimeField(null=True)


class Site(models.Model):
    name = models.SlugField(primary_key=True)
    client = models.ForeignKey(Client, on_delete=models.PROTECT)
    quota = models.PositiveIntegerField(default=250000)
    keep_days = models.PositiveSmallIntegerField(null=True)  # Drop what is older (room.expire); null: until it is full.


class EnrollmentToken(models.Model):
    """A token with which agents enrol sensors on a site: `single` enrols one, `fleet` up to `max_uses`.

    Only the digest is stored. The states and their moves are `enrollment.TRANSITIONS`; the constraints below
    tie each state to its use count and timestamps.
    """
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    digest = models.CharField(max_length=64, unique=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.CASCADE)  # Null: on the host.
    made_by = models.CharField(max_length=150, blank=True, default="")  # The actor label; "" for one made before 0.2.5.
    created = models.DateTimeField(default=timezone.now)
    expires = models.DateTimeField()
    kind = models.CharField(max_length=6, choices=[("single", "Single"), ("fleet", "Fleet")], default="single")
    max_uses = models.PositiveSmallIntegerField(default=1)
    uses = models.PositiveSmallIntegerField(default=0)
    state = models.CharField(max_length=9, choices=[(s, s.title()) for s in (
        "unused", "used", "active", "exhausted", "revoked")], default="unused")
    used = models.DateTimeField(null=True)  # First use. Audit data only: decisions read `state`.
    exhausted = models.DateTimeField(null=True)  # Audit data only.
    revoked = models.DateTimeField(null=True)  # Audit data only.
    sensor = models.ForeignKey("Sensor", null=True, on_delete=models.SET_NULL)  # Single tokens only.
    # What its agents start with: the client's `plan`, `nothing`, or the `manifest` given with the token.
    start = models.CharField(max_length=8, choices=[(s, s.title()) for s in ("plan", "nothing", "manifest")],
                             default="plan")
    manifest = models.JSONField(null=True)  # For `manifest`; its site and sensor are filled in at enrolment.
    group = models.SlugField(default="agent")  # The group its agents join (Sensor.group).

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(max_uses__gte=1, max_uses__lte=1000),
                                   name="enrollmenttoken_max_uses_range"),
            models.CheckConstraint(condition=models.Q(start__in=("plan", "nothing"), manifest__isnull=True)
                                   | models.Q(start="manifest", manifest__isnull=False),
                                   name="enrollmenttoken_start_matches_manifest"),
            models.CheckConstraint(condition=models.Q(uses__gte=0, uses__lte=models.F("max_uses")),
                                   name="enrollmenttoken_uses_range"),
            models.CheckConstraint(condition=models.Q(kind="single", max_uses=1)
                                   | models.Q(kind="fleet"), name="enrollmenttoken_single_one_use"),
            models.CheckConstraint(condition=models.Q(kind="single", state__in=("unused", "used", "revoked"))
                                   | models.Q(kind="fleet",
                                              state__in=("unused", "active", "exhausted", "revoked")),
                                   name="enrollmenttoken_state_per_kind"),
            models.CheckConstraint(condition=models.Q(state="unused", uses=0) | models.Q(state="used", uses=1)
                                   | models.Q(state="active", uses__gt=0, uses__lt=models.F("max_uses"))
                                   | models.Q(state="exhausted", uses=models.F("max_uses"))
                                   | models.Q(state="revoked", uses__lt=models.F("max_uses")),
                                   name="enrollmenttoken_uses_per_state"),
            models.CheckConstraint(condition=models.Q(used__isnull=True, uses=0)
                                   | models.Q(used__isnull=False, uses__gt=0),
                                   name="enrollmenttoken_used_on_first_use"),
            models.CheckConstraint(condition=models.Q(state="exhausted", exhausted__isnull=False)
                                   | (~models.Q(state="exhausted") & models.Q(exhausted__isnull=True)),
                                   name="enrollmenttoken_exhausted_matches_state"),
            models.CheckConstraint(condition=models.Q(state="revoked", revoked__isnull=False)
                                   | (~models.Q(state="revoked") & models.Q(revoked__isnull=True)),
                                   name="enrollmenttoken_revoked_matches_state"),
            models.CheckConstraint(condition=models.Q(kind="single") | models.Q(sensor__isnull=True),
                                   name="enrollmenttoken_sensor_single_only"),
        ]


def _match_per_kind():
    """URL, DNS and AI-agent tokens have no match; every log kind has one of its own shape (tripwires.MATCH)."""
    condition = models.Q(kind__in=(*DIRECT_KINDS, *WEB_KINDS), match="")
    for kind in LOG_KINDS:
        condition |= models.Q(kind=kind, match__regex=MATCH[kind])
    return condition


def _lure_is(key, json_type):
    """The lure has `key` and its value is JSON of `json_type`. Both tests: `jsonb_typeof` of a missing key is
    NULL, which a check constraint lets through, and `has_key` alone admits a null or a number."""
    kind = models.Func(models.F(f"lure__{key}"), function="jsonb_typeof", output_field=models.CharField())
    return models.Q(**{"lure__has_key": key}) & models.Q(models.lookups.Exact(kind, json_type))


class CanaryToken(models.Model):
    """A URL or hostname planted where no agent can go, a honey credential or identity (tripwires.LOG_KINDS), or
    a lure for AI agents that the canary listener serves (tripwires.AI_KINDS); following, resolving or using it
    raises a finding.

    The client is `site.client`. `ident` is not a credential: whoever sees it can trigger the token, which is the
    point. The states and their moves are `canaries.TRANSITIONS`; the constraints below tie each field to them.
    A log kind's `match` is the identifier its hits are found by, unique per kind; `lure` is what to plant, and any
    secret in it is bait (tripwires). URL and DNS tokens have neither. An AI-agent kind has no match, and a lure
    of exactly its own shape: a decoy MCP server its tool names, a honey LLM key the bait key, a canary document
    its form, an agent card nothing.
    """
    site = models.ForeignKey(Site, on_delete=models.PROTECT)
    kind = models.CharField(max_length=10, choices=[(kind, kind) for kind in TOKEN_KINDS])
    label = models.CharField(max_length=80)  # Where the operator planted it; never shown to whoever triggers it.
    ident = models.CharField(max_length=26, unique=True)
    response = models.CharField(max_length=8, blank=True, choices=[
        ("gif", "GIF"), ("notfound", "Not found"), ("", "None")])  # URL tokens only.
    state = models.CharField(max_length=8, choices=[("active", "Active"), ("disabled", "Disabled")],
                             default="active")
    disabled_at = models.DateTimeField(null=True)
    created = models.DateTimeField(default=timezone.now)
    created_by = models.CharField(max_length=150)  # The actor label, so a token outlives its creator's account.
    hits = models.PositiveIntegerField(default=0)
    last_hit = models.DateTimeField(null=True)
    match = models.CharField(max_length=200, blank=True, default="")
    lure = models.JSONField(default=dict)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(kind__in=TOKEN_KINDS), name="canarytoken_kind"),
            models.CheckConstraint(condition=models.Q(state__in=("active", "disabled")), name="canarytoken_state"),
            models.CheckConstraint(condition=models.Q(state="active", disabled_at__isnull=True)
                                   | models.Q(state="disabled", disabled_at__isnull=False),
                                   name="canarytoken_disabled_matches_state"),
            models.CheckConstraint(condition=models.Q(kind="url", response__in=("gif", "notfound"))
                                   | models.Q(kind__in=("dns", *LOG_KINDS, *AI_KINDS, *FILE_KINDS, *WEB_KINDS),
                                              response=""),
                                   name="canarytoken_response_per_kind"),
            models.CheckConstraint(condition=_match_per_kind(), name="canarytoken_match_per_kind"),
            # `has_key` as well as `in`: a missing key makes the `in` test NULL, which a check constraint lets through.
            models.CheckConstraint(condition=models.Q(kind__in=URL_KINDS, lure={})
                                   | models.Q(kind="aws_key", lure__has_key="secret_access_key")
                                   | models.Q(kind="ad_user") & _lure_is("key", "string")
                                   | models.Q(kind="gcp_secret") & _lure_is("password", "string")
                                   | models.Q(kind__in=("azure_app", "gcp_key", "gcp_bucket", "entra_user"))
                                   | models.Q(kind="mcp_server") & _lure_is("tools", "array")
                                   | models.Q(kind="llm_key") & _lure_is("key", "string")
                                   | models.Q(kind="ai_doc", lure__has_key="form", lure__form__in=AI_DOC_FORMS)
                                   | models.Q(kind="agent_card", lure={})
                                   | models.Q(kind="kubeconfig") & _lure_is("token", "string")
                                   | models.Q(kind__in=[k for k in FILE_KINDS if k != "kubeconfig"], lure={})
                                   | models.Q(kind="web_trap") & _lure_is("key", "string") & _lure_is("routes", "array"),
                                   name="canarytoken_lure_per_kind"),
            models.UniqueConstraint(fields=["kind", "match"], condition=~models.Q(match=""),
                                    name="canarytoken_match_unique"),
            models.CheckConstraint(condition=models.Q(label__regex=r"\S"), name="canarytoken_label_not_blank"),
            models.CheckConstraint(condition=models.Q(ident__regex=r"^[a-z2-7]{26}$"), name="canarytoken_ident_shape"),
            models.CheckConstraint(condition=models.Q(hits=0, last_hit__isnull=True)
                                   | models.Q(hits__gt=0, last_hit__isnull=False),
                                   name="canarytoken_last_hit_matches_hits"),
        ]


class Membership(models.Model):
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=[(r, r.title()) for r in ("viewer","analyst","engineer","operator")])

    class Meta:
        unique_together = ("site","user")


class Sensor(models.Model):
    name = models.SlugField(primary_key=True)
    site = models.ForeignKey(Site, on_delete=models.PROTECT)
    credential = models.CharField(max_length=64, unique=True)
    group = models.SlugField(default="default")
    desired = models.ForeignKey("Revision", null=True, on_delete=models.PROTECT, related_name="+")
    generation = models.PositiveIntegerField(default=0)
    retired = models.BooleanField(default=False)
    seen = models.DateTimeField(null=True)
    report = models.JSONField(default=dict)
    # Whether the plan's endpoint items have been placed on this sensor. Set to "placed" by services.change when
    # a revision with a file listener is applied, and never back: an operator's later rollback stands.
    endpoint_placement = models.CharField(max_length=8, choices=[("none", "None"), ("placed", "Placed")],
                                          default="none", db_default="none")
    # What its protocol decoys capture; null follows the install default (config.value("capture.default")).
    capture = models.CharField(max_length=8, null=True, blank=True)
    # Opt-in packet capture settings sent to its agent (packets.SETTINGS); null is off, the default.
    packet_capture = models.JSONField(null=True, blank=True)
    # Which run of the agent uses the credential, and from where (runs.py).
    runs = models.JSONField(default=dict, db_default=models.Value({}, models.JSONField()))
    left = models.DateTimeField(null=True, blank=True)  # When somebody stopped it, until it reports again.
    silent_after = models.PositiveSmallIntegerField(null=True, blank=True)  # Minutes; null is health.STALE_WINDOW.

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(endpoint_placement__in=("none", "placed")),
                                              name="sensor_endpoint_placement_state"),
                       models.CheckConstraint(condition=models.Q(capture__isnull=True)
                                              | models.Q(capture__in=("standard", "research")),
                                              name="sensor_capture_level")]

    @property
    def capture_level(self):
        return self.capture or config.value("capture.default")


class SensorUsage(models.Model):
    """PostgreSQL maintains the retained count for all observation writers."""
    sensor = models.OneToOneField(Sensor, primary_key=True, on_delete=models.CASCADE)
    retained = models.PositiveBigIntegerField()


class Elsewhere(models.Model):
    """A password planted at `owner` that was used at another client (elsewhere.py): the sign-in there, and the
    observation raised for the owner once it was told."""
    used = models.OneToOneField("Observation", null=True, on_delete=models.SET_NULL, related_name="+")
    planted = models.ForeignKey("Observation", null=True, on_delete=models.SET_NULL, related_name="+")
    owner = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="+")
    label = models.CharField(max_length=160)
    source = models.GenericIPAddressField()
    at = models.DateTimeField()
    told = models.DateTimeField(null=True)

    class Meta:
        indexes = [models.Index(fields=["id"], condition=models.Q(told__isnull=True), name="df_elsewhere_owed"),
                   models.Index(fields=["owner", "label", "source"], name="df_elsewhere_fold")]


# Observations that are nobody's visit: a detection's own record of others, and an agent's reach check (reach.py). What
# counts hits, sources or the first hit leaves them out.
REACH_CHECK = "reach check "
NO_VISIT = models.Q(provenance="detection") | models.Q(exception__startswith=REACH_CHECK)


class ReachCheck(models.Model):
    """One time a client's agents tried each other's decoys (reach.py)."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    made_by = models.CharField(max_length=150)
    created = models.DateTimeField()
    expires = models.DateTimeField()


class ReachResult(models.Model):
    """One connection one agent was asked for: "" until it says how it went, then one of reach.OUTCOMES."""
    check_run = models.ForeignKey(ReachCheck, on_delete=models.CASCADE, related_name="results")
    source = models.ForeignKey(Sensor, on_delete=models.CASCADE, related_name="+")
    target = models.ForeignKey(Sensor, on_delete=models.CASCADE, related_name="+")
    decoy = models.SlugField()
    address = models.GenericIPAddressField()
    port = models.PositiveIntegerField()
    outcome = models.CharField(max_length=11, blank=True, default="")
    at = models.DateTimeField(null=True)

    class Meta:
        indexes = [models.Index(fields=["target", "decoy"], name="df_reach_target")]


class DecoyTouch(models.Model):
    """When a sensor's decoy was last touched, and from where (touches.py). It outlives the observations."""
    sensor = models.ForeignKey(Sensor, on_delete=models.CASCADE)
    decoy = models.SlugField()  # A listener's id, or a decoy file's placement.
    last = models.DateTimeField()
    peer = models.GenericIPAddressField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor", "decoy"], name="decoytouch_one_per_decoy")]


class Forgotten(models.Model):
    """How many observations of one severity a full site forgot on one day to make room for new ones (room.make); ""
    is an observation that raised no finding."""
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    day = models.DateField()
    severity = models.CharField(max_length=8, blank=True, default="")
    count = models.PositiveBigIntegerField(default=0)
    last = models.DateTimeField()
    audited = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["site", "day", "severity"], name="forgotten_once_a_day")]


class UsageDay(models.Model):
    """What one client used on one UTC day (usage.roll): the billing record, kept after retention removes the rows
    it counted. Its states and moves are usage.USAGE_TRANSITIONS, moved only by usage.move_day; a closed day is
    final. `events` is a count; `sensors`, `decoys` and `tokens` are the highest seen while the day was open."""
    client = models.ForeignKey(Client, on_delete=models.PROTECT)
    day = models.DateField()
    state = models.CharField(max_length=6, default="open")
    events = models.PositiveBigIntegerField(default=0)
    sensors = models.PositiveIntegerField(default=0)
    decoys = models.PositiveIntegerField(default=0)
    tokens = models.PositiveIntegerField(default=0)
    closed_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["client", "day"], name="usageday_unique"),
            models.CheckConstraint(condition=models.Q(state__in=USAGE_STATES), name="usageday_state"),
            models.CheckConstraint(condition=models.Q(state="closed", closed_at__isnull=False)
                                   | models.Q(state="open", closed_at__isnull=True),
                                   name="usageday_closed_matches_state"),
        ]


class HealthEvent(models.Model):
    """One change of a health subject's state (healthlog.tick): a sensor, a decoy's listener, a packet capture or a
    destination. `notified` is when a notice about it went out; `notice` what happened to it."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    site = models.SlugField(blank=True, default="")  # Empty for a destination.
    kind = models.CharField(max_length=10)
    subject = models.CharField(max_length=160)  # Sensor; sensor/listener; scope:destination.
    state = models.CharField(max_length=12)
    previous = models.CharField(max_length=12, blank=True, default="")
    text = models.CharField(max_length=200)
    at = models.DateTimeField(default=timezone.now)
    notified = models.DateTimeField(null=True)
    notice = models.CharField(max_length=120, blank=True, default="")

    class Meta:
        indexes = [models.Index(fields=["client", "kind", "subject", "-at"], name="healthevent_latest"),
                   models.Index(fields=["client", "-at"], name="healthevent_client_at")]
        constraints = [models.CheckConstraint(condition=models.Q(kind__in=("sensor", "listener", "capture",
                                                                            "delivery", "room", "reach")), name="healthevent_kind")]


class ClientReport(models.Model):
    """One client's report for one month (reports.tick renders it). Its states and moves are
    reports.REPORT_TRANSITIONS, moved only by reports.move_report; the constraints below tie the rendered document
    (`data`, `pdf`, `sha256`, `rendered`) to `ready` and the reason to `failed`."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    month = models.DateField()  # The month's first day.
    state = models.CharField(max_length=10, default="queued")
    reason = models.CharField(max_length=40, blank=True, default="")  # Why it failed: reports.REPORT_REASONS.
    data = models.JSONField(null=True)  # reports.collect: everything the PDF shows.
    pdf = models.BinaryField(null=True)
    sha256 = models.CharField(max_length=64, blank=True, default="")  # Of `pdf`.
    requested_by = models.CharField(max_length=150, blank=True, default="")  # The actor label; "" when scheduled.
    emailed = models.DateTimeField(null=True)  # When reports.mail sent it to the client's recipients.
    email_result = models.CharField(max_length=60, blank=True, default="")
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(default=timezone.now)  # The last move: how long a row has been `rendering`.
    rendered = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["client", "month"], name="clientreport_unique"),
            models.CheckConstraint(condition=models.Q(state__in=REPORT_STATES), name="clientreport_state"),
            models.CheckConstraint(condition=models.Q(month__day=1), name="clientreport_month_first_day"),
            models.CheckConstraint(condition=models.Q(state="ready", data__isnull=False, pdf__isnull=False,
                                                      rendered__isnull=False, sha256__regex=r"^[0-9a-f]{64}$")
                                   | (~models.Q(state="ready") & models.Q(data__isnull=True, pdf__isnull=True,
                                                                         rendered__isnull=True, sha256="")),
                                   name="clientreport_document_matches_state"),
            models.CheckConstraint(condition=models.Q(state="failed", reason__in=REPORT_REASONS)
                                   | (~models.Q(state="failed") & models.Q(reason="")),
                                   name="clientreport_reason_matches_state"),
        ]


class Revision(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    digest = models.CharField(max_length=64)
    manifest = models.JSONField()
    created = models.DateTimeField(default=timezone.now)
    actor = models.CharField(max_length=150)

    class Meta:
        unique_together = ("sensor","digest")


class Change(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    revision = models.ForeignKey(Revision, null=True, on_delete=models.PROTECT)
    operation = models.CharField(max_length=30)
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)


class Observation(models.Model):
    event_id = models.UUIDField(db_index=True)
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    revision = models.ForeignKey(Revision, on_delete=models.PROTECT)
    transport_revision = models.ForeignKey(Revision, null=True, on_delete=models.PROTECT,
                                           related_name="+", db_index=False)
    observed = models.DateTimeField(db_index=True)
    ingested = models.DateTimeField(default=timezone.now)
    listener = models.SlugField()
    peer = models.GenericIPAddressField()
    peer_topology = models.CharField(max_length=16, default="unknown", db_default="unknown")
    lineage = models.UUIDField(null=True)
    lineage_until = models.DateTimeField(null=True)
    placement = models.SlugField(blank=True)
    audience = models.CharField(max_length=16, blank=True)
    action = models.CharField(max_length=16)
    outcome = models.CharField(max_length=24)
    exception = models.CharField(max_length=64, blank=True)
    enrichment = models.CharField(max_length=16, default="disabled")
    provenance = models.CharField(max_length=20, default="sensor")
    # Who touched a decoy file, as the agent's OS reported it ({user?, process?, pid?}); null for network events.
    actor = models.JSONField(null=True, blank=True)
    # What a network decoy kept of the request or connection (contracts.Detail, as Detail.stored); null when the
    # sensor sent none. Bounded and sanitised at ingest; a password only as a keyed digest, or encrypted under
    # research capture (credentials.store, research.purge).
    detail = models.JSONField(null=True, blank=True)

    class Meta:
        unique_together = ("sensor","event_id")
        indexes = [models.Index(fields=["sensor","lineage","observed"], condition=models.Q(lineage__isnull=False),
                                name="df_lineage_events"),
                   models.Index(fields=["ingested", "sensor"], name="df_observation_ingested"),  # usage.measure counts by day.
                   models.Index(fields=["peer", "observed"], name="df_observation_peer"),  # sources.py: one address's rows.
                   # services.sprayed: every sign-in asks where else its password was tried, under the site's lock.
                   models.Index(KeyTransform("password_digest", KeyTransform("credential", "detail")), "observed",
                                condition=models.Q(detail__credential__password_digest__isnull=False),
                                name="df_observation_password")]


def _resolution_matches(state_field):
    """Resolved carries a listed resolve reason; every other state carries none."""
    return (models.Q(**{state_field: "resolved", "resolution__in": RESOLVE_REASONS})
            | (~models.Q(**{state_field: "resolved"}) & models.Q(resolution="")))


def _event_matches_state(state_field):
    return (models.Q(event="acknowledge", **{state_field: "acknowledged"})
            | models.Q(event="resolve", **{state_field: "resolved"})
            | models.Q(event="reopen", **{state_field: "open"}))


class Incident(models.Model):
    """Findings of one client and site from one source, close in time; people act on these (incidents.act).

    Its states and moves are incidents.INCIDENT_TRANSITIONS; the constraints below tie each state to its stamps.
    The source is a network peer (`peer`) or a sensor's host and the local user (`host`): see rules.Rule.group_by."""
    client = models.ForeignKey(Client, on_delete=models.PROTECT)  # site.client, for per-client lists.
    site = models.ForeignKey(Site, on_delete=models.PROTECT)
    source_kind = models.CharField(max_length=4, choices=[(k, k.capitalize()) for k in SOURCE_KINDS])
    source = models.CharField(max_length=255)
    source_user = models.CharField(max_length=120, blank=True)
    state = models.CharField(max_length=16, choices=[(s, s.capitalize()) for s in STATES], default="open")
    resolution = models.CharField(max_length=16, blank=True, default="")
    severity = models.CharField(max_length=8, choices=[(s, s.capitalize()) for s in SEVERITIES])  # Its findings' highest.
    opened = models.DateTimeField()  # The earliest finding's observation time.
    last_seen = models.DateTimeField()  # The latest; never moves back.
    acknowledged_at = models.DateTimeField(null=True)
    resolved_at = models.DateTimeField(null=True)
    reopened = models.PositiveIntegerField(default=0)
    created = models.DateTimeField(default=timezone.now)
    uid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)  # Names it outside this install (PSA marker).
    # Whether a program that thinks is behind it, and what says so (driver.py); {} before anybody looked.
    driver = models.JSONField(default=dict, blank=True, db_default=models.Value({}, models.JSONField()))
    # Who works on it (incidents.assign): someone who can act on its site, or nobody.
    assignee = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="+")

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(state__in=STATES), name="incident_state"),
            models.CheckConstraint(condition=models.Q(severity__in=SEVERITIES), name="incident_severity"),
            models.CheckConstraint(condition=models.Q(source_kind__in=SOURCE_KINDS), name="incident_source_kind"),
            models.CheckConstraint(condition=_resolution_matches("state"), name="incident_resolution_matches_state"),
            models.CheckConstraint(condition=models.Q(state="open", acknowledged_at__isnull=True,
                                                      resolved_at__isnull=True)
                                   | models.Q(state="acknowledged", acknowledged_at__isnull=False,
                                              resolved_at__isnull=True)
                                   | models.Q(state="resolved", resolved_at__isnull=False),
                                   name="incident_stamps_match_state"),
            # But for a provider's log that names an account and no address (tripwires.UNKNOWN_SOURCE).
            models.CheckConstraint(condition=~models.Q(source_kind="peer") | models.Q(source_user="") | models.Q(source="0.0.0.0"),
                                   name="incident_peer_has_no_user"),
            models.CheckConstraint(condition=models.Q(last_seen__gte=models.F("opened")), name="incident_seen_order"),
        ]
        indexes = [models.Index("site", "source_kind", "source", "source_user", models.F("id").desc(),
                                name="df_incident_source"),
                   models.Index(fields=["client", "state"], name="df_incident_client"),
                   models.Index(fields=["source", "last_seen"], name="df_incident_by_source")]  # sources.py


class IncidentSummary(models.Model):
    """The AI summary of one incident (ai.summaries.tick generates it). Its states and moves are
    ai.summaries.SUMMARY_TRANSITIONS, moved only by ai.summaries.move; the constraints below tie the body to
    `ready` and `stale` and the reason to `failed`. The playbook explanation never depends on this row."""
    incident = models.OneToOneField(Incident, on_delete=models.CASCADE, related_name="summary")
    state = models.CharField(max_length=10, default="queued")
    reason = models.CharField(max_length=40, blank=True, default="")  # Why it failed: SUMMARY_REASONS.
    body = models.JSONField(null=True)  # {what, how_bad, actions: [{key, text}]}, with real values.
    provider = models.CharField(max_length=50, blank=True, default="")  # The host profile that answered.
    model = models.CharField(max_length=200, blank=True, default="")
    input_digest = models.CharField(max_length=64, blank=True, default="")  # Of the input the body was made from.
    tokens_in = models.PositiveIntegerField(default=0)
    tokens_out = models.PositiveIntegerField(default=0)
    requested_by = models.CharField(max_length=150)  # The actor label.
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(default=timezone.now)  # The last move: how long a row has been `generating`.

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(state__in=SUMMARY_STATES), name="incidentsummary_state"),
            models.CheckConstraint(condition=models.Q(state__in=WITH_BODY, body__isnull=False)
                                   | (~models.Q(state__in=WITH_BODY) & models.Q(body__isnull=True)),
                                   name="incidentsummary_body_matches_state"),
            models.CheckConstraint(condition=models.Q(state="failed", reason__in=SUMMARY_REASONS)
                                   | (~models.Q(state="failed") & models.Q(reason="")),
                                   name="incidentsummary_reason_matches_state"),
        ]
        indexes = [models.Index(fields=["state", "updated"], name="df_summary_queue")]


class IncidentNote(models.Model):
    """A line in an incident's history that is not a state move (incidents.note): an analyst's note, a playbook
    pack's note, an assignment, or a source marked as expected."""
    KINDS = ("note", "assignment", "expected")
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="notes")
    kind = models.CharField(max_length=12, default="note")
    author = models.CharField(max_length=150)
    text = models.TextField(max_length=4000)
    created = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(kind__in=("note", "assignment", "expected")),
                                              name="incidentnote_kind")]
        indexes = [models.Index(fields=["incident", "created"], name="df_incidentnote_incident")]


class ExpectedSource(models.Model):
    """An address a client expects to touch its decoys (a vulnerability scanner, an admin's audit): while it is
    active, an observation from it on the client's (or one site's) decoys is stored with this as its exception and
    raises no finding, as a deployment's automation exception does. Marked from an incident (incidents.expect)."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE, related_name="expected_sources")
    site = models.ForeignKey(Site, null=True, blank=True, on_delete=models.CASCADE)  # Null: every site of the client.
    address = models.GenericIPAddressField()
    reason = models.CharField(max_length=200)
    until = models.DateTimeField(null=True, blank=True)  # Null: until withdrawn.
    created_by = models.CharField(max_length=150)
    created = models.DateTimeField(default=timezone.now)
    withdrawn = models.DateTimeField(null=True, blank=True)
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        indexes = [models.Index(fields=["client", "address"], name="df_expected_client_address")]


class IncidentMove(models.Model):
    """One incident move (incidents.move): who, which event, the state it left, and the resolve reason."""
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="moves")
    event = models.CharField(max_length=12)
    state = models.CharField(max_length=16)
    reason = models.CharField(max_length=16, blank=True, default="")
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(event__in=EVENTS), name="incidentmove_event"),
            models.CheckConstraint(condition=models.Q(event="resolve", reason__in=RESOLVE_REASONS)
                                   | (~models.Q(event="resolve") & models.Q(reason="")),
                                   name="incidentmove_resolve_reason"),
            models.CheckConstraint(condition=_event_matches_state("state"), name="incidentmove_event_matches_state"),
        ]


class Finding(models.Model):
    evidence = models.OneToOneField(Observation, on_delete=models.CASCADE)
    incident = models.ForeignKey(Incident, on_delete=models.PROTECT, related_name="findings")
    title = models.CharField(max_length=120)
    reason = models.TextField()
    rule = models.SlugField()
    severity = models.CharField(max_length=8, choices=[(s, s.capitalize()) for s in SEVERITIES])  # The rule's.
    version = models.PositiveIntegerField(default=1)
    # The state (kept as `disposition` for API compatibility); it moves only by incidents.move_finding.
    disposition = models.CharField(max_length=16, choices=[(s, s.capitalize()) for s in STATES], default="open")
    resolution = models.CharField(max_length=16, blank=True, default="")  # The resolve reason, while resolved.

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(severity__in=SEVERITIES), name="finding_severity"),
            models.CheckConstraint(condition=models.Q(disposition__in=STATES), name="finding_disposition_state"),
            models.CheckConstraint(condition=_resolution_matches("disposition"),
                                   name="finding_resolution_matches_state"),
        ]

    @property
    def incident_page(self):
        """Where people act on this finding: its incident's page in the console."""
        return f"/app/incidents/{self.incident_id}"


class CanaryHit(models.Model):
    """One recorded trigger of a canary token, with the observation it raised; repeats in its window are `folded`."""
    token = models.ForeignKey(CanaryToken, on_delete=models.PROTECT)
    observation = models.OneToOneField(Observation, on_delete=models.CASCADE)  # Retention removes the hit too.
    at = models.DateTimeField(default=timezone.now)
    source = models.GenericIPAddressField()
    detail = models.JSONField(default=dict)
    folded = models.PositiveIntegerField(default=0)  # Later hits inside this hit's window ("+N more").
    preview = models.CharField(max_length=40, blank=True)  # The link-preview service, when one fetched it.

    class Meta:
        indexes = [models.Index(fields=["token", "at"], name="df_canary_hits")]


class CanaryEvent(models.Model):
    """A log event already counted for a token, by the provider's event id: a replayed or re-read event is never
    counted twice (canaries.record). Rows older than canaries.EVENT_KEEP are pruned; no reader looks back so far."""
    token = models.ForeignKey(CanaryToken, on_delete=models.CASCADE)
    event_id = models.CharField(max_length=200)
    seen = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["token", "event_id"], name="canaryevent_unique"),
            models.CheckConstraint(condition=~models.Q(event_id=""), name="canaryevent_id_not_blank"),
        ]
        indexes = [models.Index(fields=["seen"], name="df_canary_event_seen")]


class CloudConnector(models.Model):
    """One reader of a provider's log for one client (cloud.tick polls it). The host config block of the same name
    holds where the provider is and which files hold the credentials; this row holds none of that. Its states and
    moves are cloud.CONNECTOR_TRANSITIONS, moved only by cloud.move_connector; the constraints below tie the
    reason to `failing` and a cursor to `ok`."""
    name = models.SlugField(unique=True)
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    type = models.CharField(max_length=8)
    state = models.CharField(max_length=10, default="new")
    reason = models.CharField(max_length=40, blank=True, default="")  # Why it fails: cloud.CONNECTOR_REASONS.
    cursor = models.DateTimeField(null=True)  # Everything before it has been read and recorded.
    resume = models.JSONField(null=True)  # Where an unfinished round of queries goes on (cloud.Session.round).
    checked = models.DateTimeField(null=True)  # When the last poll began or ended.
    created = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(type__in=CONNECTOR_TYPES), name="cloudconnector_type"),
            models.CheckConstraint(condition=models.Q(state__in=CONNECTOR_STATES), name="cloudconnector_state"),
            models.CheckConstraint(condition=models.Q(state="failing", reason__in=CONNECTOR_REASONS)
                                   | (~models.Q(state="failing") & models.Q(reason="")),
                                   name="cloudconnector_reason_matches_state"),
            models.CheckConstraint(condition=~models.Q(state="ok") | models.Q(cursor__isnull=False,
                                                                             checked__isnull=False),
                                   name="cloudconnector_ok_has_cursor"),
        ]


class Review(models.Model):
    """One finding move (incidents.move_finding): the event, the state it left the finding in, and its reason.

    Older rows keep their free-text reason; a resolve always carries one of incidents.RESOLVE_REASONS."""
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    event = models.CharField(max_length=12)
    reason = models.CharField(max_length=40, default="", db_default="")
    disposition = models.CharField(max_length=16)  # The state after the move.
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(event__in=EVENTS), name="review_event"),
            models.CheckConstraint(condition=models.Q(disposition__in=STATES), name="review_state"),
            models.CheckConstraint(condition=~models.Q(event="resolve") | models.Q(reason__in=RESOLVE_REASONS),
                                   name="review_resolve_reason"),
            models.CheckConstraint(condition=_event_matches_state("disposition"), name="review_event_matches_state"),
        ]


class Delivery(models.Model):
    """One job for the worker: an observation `record` for a site destination, an incident `notice` for an org or
    client destination (notify.enqueue), or a `health` record (healthlog.enqueue), whose `snapshot` is the whole body
    sent, so it outlives the history it came from. `delivery_subject` ties each kind to its own fields."""
    target = models.ForeignKey("DestinationRevision", null=True, on_delete=models.PROTECT)
    kind = models.CharField(max_length=6, default="record")
    evidence = models.ForeignKey(Observation, null=True, on_delete=models.CASCADE)
    incident = models.ForeignKey(Incident, null=True, on_delete=models.CASCADE)  # Retention takes its notices.
    event = models.CharField(max_length=12, blank=True)  # A notice's notify.NOTICE_EVENTS entry.
    sequence = models.PositiveIntegerField(default=0)  # notify.sequence: repeats of one event stay apart.
    snapshot = models.JSONField(null=True)  # notify.snapshot of the incident when the notice was enqueued.
    destination = models.SlugField()
    state = models.CharField(max_length=20, default="queued")
    attempts = models.PositiveIntegerField(default=0)
    due = models.DateTimeField(default=timezone.now, db_index=True)
    reason = models.CharField(max_length=120, blank=True)
    acknowledged = models.DateTimeField(null=True)
    verified = models.DateTimeField(null=True)

    class Meta:
        indexes = [models.Index(fields=["destination", "due", "id"],
                                condition=models.Q(state__in=["queued", "delayed", "leased"]),
                                name="df_delivery_ready"),
                   models.Index(fields=["destination","due"], condition=models.Q(state__in=["written","acknowledged"]),
                                name="df_completed_window")]
        constraints = [
            models.CheckConstraint(condition=models.Q(state__in=DELIVERY_STATES), name="delivery_state"),
            models.CheckConstraint(condition=models.Q(state="acknowledged", acknowledged__isnull=False)
                                   | (~models.Q(state="acknowledged") & models.Q(acknowledged__isnull=True)),
                                   name="delivery_acknowledged_matches_state"),
            # Every finished row was attempted; a queued row may be a replay and keeps its attempts.
            models.CheckConstraint(condition=models.Q(state__in=("queued", "leased")) | models.Q(attempts__gte=1),
                                   name="delivery_attempts_match_state"),
            models.CheckConstraint(condition=models.Q(kind="record", evidence__isnull=False, incident__isnull=True,
                                                      event="", sequence=0, snapshot__isnull=True)
                                   | models.Q(kind="notice", evidence__isnull=True, incident__isnull=False,
                                              event__in=NOTICE_EVENTS, snapshot__isnull=False)
                                   | models.Q(kind="health", evidence__isnull=True, incident__isnull=True,
                                              event__in=("change", "heartbeat", "quiet"), snapshot__isnull=False),
                                   name="delivery_subject"),
            models.UniqueConstraint(fields=["destination", "evidence"], condition=models.Q(kind="record"),
                                    name="delivery_record_unique"),
            models.UniqueConstraint(fields=["destination", "incident", "event", "sequence"],
                                    condition=models.Q(kind="notice"), name="delivery_notice_unique"),
            # `sequence` is the health event's id, or the minute of a heartbeat: neither goes out twice.
            models.UniqueConstraint(fields=["destination", "target", "event", "sequence"],
                                    condition=models.Q(kind="health"), nulls_distinct=False,
                                    name="delivery_health_unique"),
        ]


class PsaTicket(models.Model):
    """The one PSA ticket of an incident at a PSA destination (psa.deliver). Its states and moves are
    psa.TICKET_TRANSITIONS, moved only by psa.move_ticket; the constraints below tie the remote id to the state."""
    destination = models.SlugField()
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE)  # Retention takes its tickets.
    external_id = models.CharField(max_length=64, blank=True, default="")  # The PSA's ticket id, once known.
    state = models.CharField(max_length=10, default="creating")
    reason = models.CharField(max_length=120, blank=True, default="")  # Why it failed: a fixed vocabulary.
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["destination", "incident"], name="psaticket_unique"),
            models.CheckConstraint(condition=models.Q(state__in=TICKET_STATES), name="psaticket_state"),
            models.CheckConstraint(condition=models.Q(state__in=("open", "closed")) & ~models.Q(external_id="")
                                   | ~models.Q(state__in=("open", "closed")) & models.Q(external_id=""),
                                   name="psaticket_external_matches_state"),
        ]


class Replay(models.Model):
    delivery = models.ForeignKey(Delivery,on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)
    previous_reason = models.CharField(max_length=120)


class Commission(models.Model):
    digest = models.CharField(max_length=64, unique=True)
    revision = models.ForeignKey(Revision, on_delete=models.CASCADE)
    placement = models.SlugField()
    destination = models.SlugField()
    actor = models.CharField(max_length=150)
    issued = models.DateTimeField(default=timezone.now)
    expires = models.DateTimeField()
    evidence = models.OneToOneField(Observation, null=True, on_delete=models.CASCADE)


class IntelApproval(models.Model):
    finding = models.OneToOneField(Finding, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    approved = models.DateTimeField(default=timezone.now)
    receiver = models.URLField(max_length=500)
    bundle = models.JSONField()
    state = models.CharField(max_length=16, default="queued")
    detail = models.CharField(max_length=120, blank=True)
    status_id = models.UUIDField(null=True)
    due = models.DateTimeField(default=timezone.now, db_index=True)
    attempts = models.PositiveIntegerField(default=0)


class RuntimeRevision(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    profile = models.JSONField()
    actor = models.CharField(max_length=150)
    created = models.DateTimeField(auto_now_add=True)

class DestinationRevision(models.Model):
    """One version of a named destination. `site` scope carries observation records (targets.targets); `org` and
    `client` scope carry incident notices (notify.routes_for). The newest revision per scope, owner and name decides."""
    scope = models.CharField(max_length=6, default="site")
    site = models.ForeignKey(Site, null=True, on_delete=models.PROTECT)
    client = models.ForeignKey(Client, null=True, on_delete=models.PROTECT)
    name = models.SlugField()
    profile = models.SlugField()
    config = models.JSONField()
    options = models.JSONField(default=dict)  # The console's part, e.g. {"filter": {min_severity, events, clients}}.
    enabled = models.BooleanField()
    actor = models.CharField(max_length=150)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(scope="site", site__isnull=False, client__isnull=True)
                                   | models.Q(scope="client", site__isnull=True, client__isnull=False)
                                   | models.Q(scope="org", site__isnull=True, client__isnull=True),
                                   name="destinationrevision_scope"),
        ]


class ClientRouting(models.Model):
    """A client's routing mode for one notice type (notify.routes); a type without a row inherits."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    type = models.CharField(max_length=16)
    mode = models.CharField(max_length=8, default="inherit")

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["client", "type"], name="clientrouting_unique"),
            models.CheckConstraint(condition=models.Q(mode__in=MODES), name="clientrouting_mode"),
            models.CheckConstraint(condition=models.Q(type__in=NOTICE_TYPES), name="clientrouting_type"),
        ]


class DestinationProbe(models.Model):
    revision = models.ForeignKey(DestinationRevision, on_delete=models.PROTECT)
    actor = models.CharField(max_length=150)
    requested = models.DateTimeField(auto_now_add=True)
    completed = models.DateTimeField(null=True)
    result = models.CharField(max_length=100, blank=True)

class FleetSample(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.CASCADE)
    destination = models.SlugField()
    minute = models.DateTimeField()
    pending = models.PositiveIntegerField()
    oldest = models.DateTimeField(null=True)
    completed = models.PositiveIntegerField()
    fresh = models.PositiveIntegerField()
    fresh_p95 = models.DurationField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor","destination","minute"], name="df_sample_minute")]
        indexes = [models.Index(fields=["minute"], name="df_sample_by_minute")]

class SearchRequest(models.Model):
    delivery = models.ForeignKey(Delivery, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    requested = models.DateTimeField(auto_now_add=True)
    completed = models.DateTimeField(null=True)
    result = models.CharField(max_length=100, blank=True)


class ApiToken(models.Model):
    """Bearer credential; only the SHA-256 digest of the raw token is stored."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=80)
    digest = models.CharField(max_length=64, unique=True)
    created = models.DateTimeField(auto_now_add=True)
    last_used = models.DateTimeField(null=True)
    expires = models.DateTimeField(null=True)
    revoked = models.DateTimeField(null=True)
    # "" carries its user's authority; "feeds" only reads the pull-only exports (feeds.py), whoever made it.
    scope = models.CharField(max_length=8, blank=True, default="")


class Blocklist(models.Model):
    """A firewall blocklist pulled from /api/v1/feeds/blocklist/<slug>.<txt|csv|json> (feeds.py): the public
    addresses of incidents at or above `min_severity`, seen in the last `days`, for `clients` (null: every one)."""
    slug = models.SlugField(primary_key=True, max_length=40)
    clients = models.JSONField(null=True, blank=True)
    min_severity = models.CharField(max_length=8, default="high")
    days = models.PositiveIntegerField(default=30)
    limit = models.PositiveIntegerField(default=10000)
    # How many agents or sensors have to have seen an address: with 2, one that lies cannot have it blocked.
    min_sensors = models.PositiveSmallIntegerField(default=1, db_default=1, validators=[MinValueValidator(1), MaxValueValidator(10)])
    created_by = models.CharField(max_length=150)
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(min_severity__in=SEVERITIES),
                                              name="blocklist_severity")]


class MfaDevice(models.Model):
    """A local account's second factor (mfa.py): an authenticator app (TOTP, its secret encrypted under the
    manager's secret) or a passkey (WebAuthn: its credential id and public key)."""
    KINDS = (("totp", "Authenticator app"), ("passkey", "Passkey"))
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="mfa_devices")
    kind = models.CharField(max_length=10, choices=KINDS)
    name = models.CharField(max_length=80)
    secret_enc = models.TextField(blank=True, default="")
    last_step = models.BigIntegerField(default=0)  # TOTP: the newest time step used; an older or equal one is refused.
    credential_id = models.CharField(max_length=1400, blank=True, default="")  # Passkey: base64url.
    public_key = models.BinaryField(default=b"")
    sign_count = models.BigIntegerField(default=0)
    created = models.DateTimeField(default=timezone.now)
    last_used = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["credential_id"], condition=~models.Q(credential_id=""),
                                               name="mfa_passkey_unique")]


class RecoveryCode(models.Model):
    """One of a local account's ten single-use recovery codes; only its SHA-256 digest is stored."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="recovery_codes")
    digest = models.CharField(max_length=64)
    used = models.DateTimeField(null=True)


class SignInFailure(models.Model):
    """Wrong passwords on /login/ (throttle.py): per address and typed user name, and per address alone."""
    key = models.CharField(max_length=220, primary_key=True)
    failures = models.PositiveIntegerField(default=0)
    since = models.DateTimeField(db_index=True)
    locked_until = models.DateTimeField(null=True)


class MfaState(models.Model):
    """Failed second-factor attempts of one account, for the lockout."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, primary_key=True)
    failures = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True)


class Payload(models.Model):
    """A file the fetch worker retrieved from a URL a client asked a research decoy to fetch (fetcher.py): its
    hashes and what its bytes say, never run, unpacked or rendered. The file itself is SAMPLES_DIR/<sha256>.bin.gz,
    readable by an MSSP admin only."""
    sha256 = models.CharField(max_length=64, primary_key=True)
    md5 = models.CharField(max_length=32)
    sha1 = models.CharField(max_length=40)
    size = models.PositiveIntegerField()
    kind = models.CharField(max_length=24)  # fetcher.KINDS: elf, pe, mach-o, script, archive, html, text, data
    arch = models.CharField(max_length=24, blank=True)
    indicators = models.JSONField(default=dict)  # {urls, ips, domains} from its printable strings
    lookups = models.JSONField(default=dict)  # {urlhaus, virustotal}: what each said of its sha256
    first_seen = models.DateTimeField(default=timezone.now)
    stored = models.BooleanField(default=True)  # False once retention removed the file


class UploadPart(models.Model):
    """A part of a file written to an agent's SMB decoy, held until the file is whole (uploads.py)."""
    sensor = models.ForeignKey(Sensor, on_delete=models.CASCADE)
    observation = models.ForeignKey(Observation, on_delete=models.CASCADE)
    sha256 = models.CharField(max_length=64)
    index = models.PositiveIntegerField()
    parts = models.PositiveIntegerField()
    data = models.BinaryField()
    received = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor", "observation", "sha256", "index"],
                                               name="uploadpart_unique")]


class Setting(models.Model):
    """One install setting saved in the console (config.py): a scalar's `value`, a section's table, or an encrypted
    secret (`secret_enc`, under the manager's secret). The host config pins any of them."""
    key = models.CharField(max_length=200, primary_key=True)
    value = models.JSONField(null=True, blank=True)
    secret_enc = models.TextField(blank=True, default="")
    updated_by = models.CharField(max_length=150, blank=True)
    updated = models.DateTimeField(default=timezone.now)


class SelfTest(models.Model):
    """A reachability self-test (reachability.py): asked for in the console, run by the worker over its egress,
    which is the only service that can reach the internet. `result` is the list of checks; `ok` is None until done."""
    actor = models.CharField(max_length=150)
    requested = models.DateTimeField(default=timezone.now)
    completed = models.DateTimeField(null=True, blank=True)
    ok = models.BooleanField(null=True)
    target = models.CharField(max_length=500, blank=True)
    result = models.JSONField(default=list)


class ReleaseCheck(models.Model):
    """What the worker last learned of newer releases (releases.py): one row. The manager only reads it."""
    due = models.DateTimeField(default=timezone.now)  # When to ask next.
    checked = models.DateTimeField(null=True)  # The last answer that was understood.
    tag = models.CharField(max_length=40, blank=True, default="")  # The newest release's tag, such as v0.2.5.
    published = models.DateTimeField(null=True)
    error = models.CharField(max_length=80, blank=True, default="")  # Why the last attempt gave no answer.


class UserPreference(models.Model):
    """How one person wants the console (preferences.py); no row means the defaults."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, primary_key=True)
    values = models.JSONField(default=dict)


class SignIn(models.Model):
    """What a signed-in session is known by to its owner (devices.py). The session holds this row's id; the row
    never holds the session's key."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="sign_ins")
    how = models.CharField(max_length=10)  # The second factor it gave, as mfa.mark has it.
    agent = models.CharField(max_length=300, blank=True, default="")
    address = models.CharField(max_length=45, blank=True, default="")
    created = models.DateTimeField(default=timezone.now)
    seen = models.DateTimeField(default=timezone.now, db_index=True)


class Heartbeat(models.Model):
    """The last sign of life of one long-running service (upkeep.beat): at most one write a minute each."""
    service = models.CharField(max_length=40, primary_key=True)
    version = models.CharField(max_length=40, blank=True)
    host = models.CharField(max_length=255, blank=True)
    started = models.DateTimeField(default=timezone.now)
    at = models.DateTimeField(default=timezone.now)
    recent = models.JSONField(default=list, blank=True)  # Its last warnings and errors (upkeep.RECENT_KEPT).


class BackupRequest(models.Model):
    """"Back up now" from the console: the backup service (deploy/backup.sh) polls for these and marks them done."""
    actor = models.CharField(max_length=150)
    requested = models.DateTimeField(default=timezone.now)
    done = models.DateTimeField(null=True, blank=True)
    ok = models.BooleanField(null=True)


class PacketCapture(models.Model):
    """The packets of one observation's conversation that its agent captured and uploaded (packets.receive): kept
    as PCAP_DIR/<file>, the gzipped pcapng encrypted under the manager's secret, until PCAP_RETENTION_DAYS."""
    observation = models.OneToOneField(Observation, on_delete=models.CASCADE)
    sensor = models.ForeignKey(Sensor, on_delete=models.CASCADE)
    file = models.CharField(max_length=64, unique=True)
    size = models.PositiveIntegerField()  # Gzip bytes received: what counts against daily_mb.
    packets = models.PositiveIntegerField()
    backend = models.CharField(max_length=16)  # af_packet, bpf, npcap or pktmon
    sha256 = models.CharField(max_length=64)  # Of the pcapng.
    first = models.DateTimeField()  # The first and last packet's time.
    last = models.DateTimeField()
    received = models.DateTimeField(default=timezone.now, db_index=True)


class Fetch(models.Model):
    """One URL to fetch for one observation's session: queued at ingest, claimed by the fetch worker."""
    observation = models.ForeignKey(Observation, on_delete=models.CASCADE)
    url = models.CharField(max_length=2048)
    url_digest = models.CharField(max_length=64, db_index=True)  # SHA-256 of the URL: a repeat within a day is not fetched again
    user_agent = models.CharField(max_length=64)
    state = models.CharField(max_length=12, default="queued")
    reason = models.CharField(max_length=120, blank=True)
    payload = models.ForeignKey(Payload, null=True, on_delete=models.SET_NULL)
    queued = models.DateTimeField(default=timezone.now)
    claimed = models.DateTimeField(null=True)
    finished = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(state__in=(
            "queued", "fetching", "retrieved", "failed", "refused", "repeat")), name="fetch_state")]
        indexes = [models.Index(fields=["state", "queued"], name="df_fetch_queue")]


class SourceProfile(models.Model):
    """What open data says of one source address (enrich.profile.build): a fact about the internet, held once per
    address and naming no client. The enrich worker writes it; reverse DNS is filled by the fetch worker through Tor."""
    ip = models.GenericIPAddressField(primary_key=True)
    profile = models.JSONField(default=dict)
    version = models.CharField(max_length=16, blank=True)  # enrich.data.Dataset.version it was built from
    enriched = models.DateTimeField(default=timezone.now)
    ptr = models.CharField(max_length=253, blank=True)
    ptr_confirmed = models.BooleanField(default=False)  # The name resolves back to the address.
    ptr_state = models.CharField(max_length=8, default="none")
    ptr_checked = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(ptr_state__in=(
            "none", "wanted", "done", "failed")), name="source_profile_ptr_state")]
        indexes = [models.Index(fields=["ptr_state", "enriched"], name="df_source_ptr_queue"),
                   models.Index(fields=["version"], name="df_source_version")]


class EnrichSource(models.Model):
    """The state of one enrichment data source (a database or a feed), copied from the worker's state.json so the
    console can show what the profiles were built from without reading the worker's volume."""
    name = models.CharField(max_length=40, primary_key=True)  # geo, asn, ip2asn, feed:<id>
    fetched = models.DateTimeField(null=True)
    checked = models.DateTimeField(null=True)
    error = models.CharField(max_length=200, blank=True)
    entries = models.PositiveIntegerField(null=True)
    detail = models.CharField(max_length=200, blank=True)  # The DB-IP file, or the feed title


class Detection(models.Model):
    """A custom detection: its YAML as written and the spec it parsed to (detections.py). `source` says where it
    is edited: the console, or files synced with `deceptionfield detections sync` (read-only in the console)."""
    slug = models.SlugField(max_length=49, unique=True)  # The YAML's id; the finding rule is "custom-<slug>".
    yaml = models.TextField()
    spec = models.JSONField(default=dict)  # detections.Spec, by alias
    enabled = models.BooleanField(default=True)
    source = models.CharField(max_length=8, default="console")
    version = models.PositiveIntegerField(default=1)
    created_by = models.CharField(max_length=150, blank=True)
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(auto_now=True)
    strikes = models.PositiveSmallIntegerField(default=0)  # Regular expressions that ran out of time.
    problem = models.CharField(max_length=200, blank=True)  # Why the worker turned it off.

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(source__in=("console", "file")),
                                              name="detection_source")]


class DetectionCursor(models.Model):
    """Where the worker's evaluation of custom detections has reached: the last observation read, by ingest time
    and id. One row (pk 1)."""
    ingested = models.DateTimeField(null=True)
    observation = models.BigIntegerField(default=0)


class PackEnablement(models.Model):
    """A playbook pack turned on (or off) for one client, or for the organization when `client` is null: a client's
    own row wins over the organization's (packs.enablements). `settings` names the destinations its notify and
    webhook actions use: {notify, webhook}."""
    client = models.ForeignKey(Client, null=True, blank=True, on_delete=models.CASCADE)
    pack = models.SlugField(max_length=49)
    version = models.CharField(max_length=8, default="1.0")
    enabled = models.BooleanField(default=True)
    dry_run = models.BooleanField(default=False)
    settings = models.JSONField(default=dict)
    changed_by = models.CharField(max_length=150, blank=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["client", "pack"], name="pack_enablement_client"),
                       models.UniqueConstraint(fields=["pack"], condition=models.Q(client__isnull=True),
                                               name="pack_enablement_org")]


class PackRun(models.Model):
    """One action of a pack on one incident: what it did (or in dry run would have done). Once per incident, pack,
    action and mode; `until` is when a suppress-repeats hold ends."""
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="pack_runs")
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    pack = models.SlugField(max_length=49)
    version = models.CharField(max_length=8)
    action = models.PositiveSmallIntegerField()  # Its index in the pack's actions.
    kind = models.CharField(max_length=20)
    dry_run = models.BooleanField(default=False)
    outcome = models.CharField(max_length=8)
    detail = models.CharField(max_length=400, blank=True)
    at = models.DateTimeField(default=timezone.now)
    until = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["incident", "pack", "action", "dry_run"], name="pack_run_once"),
                       models.CheckConstraint(condition=models.Q(outcome__in=("done", "would", "skipped", "limited",
                                                                              "failed")), name="pack_run_outcome")]
        indexes = [models.Index(fields=["pack", "client", "at"], name="df_pack_run_rate")]


class PackCheck(models.Model):
    """A ticked step of a pack's checklist on one incident."""
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="pack_checks")
    pack = models.SlugField(max_length=49)
    step = models.PositiveSmallIntegerField()
    checked_by = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["incident", "pack", "step"], name="pack_check_once")]


class PackCursor(models.Model):
    """Where the worker's pack pass has reached: the last finding read. One row (pk 1)."""
    finding = models.BigIntegerField(default=0)


class ReplyDay(models.Model):
    """How many decoy replies one client's decoys asked the self-hosted model for on one UTC day (replies.py)."""
    client = models.ForeignKey(Client, on_delete=models.CASCADE)
    day = models.DateField()
    calls = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["client", "day"], name="reply_day_once")]


class AgentRollout(models.Model):
    """A version of the agent on its way to every machine (rollout.py): which ones got it first, and since when all may."""
    version = models.CharField(max_length=40, primary_key=True)
    started = models.DateTimeField()
    first = models.JSONField(default=list)  # Sensor names.
    everyone = models.DateTimeField(null=True)  # When an MSSP admin let it go on; null while it follows the clock.
    by = models.CharField(max_length=150, blank=True)


class Approval(models.Model):
    """An action one MSSP admin asked for and another has to agree to (approvals.py)."""
    kind = models.CharField(max_length=20)
    target = models.CharField(max_length=200)
    digest = models.CharField(max_length=32)  # Of the value asked for: another one is another request.
    summary = models.CharField(max_length=300)
    changes = models.JSONField(default=list, db_default=models.Value([], models.JSONField()))  # What the other admin reads: [{field, before, after}], no secret's text.
    asked_by = models.CharField(max_length=150)
    asked = models.DateTimeField()
    state = models.CharField(max_length=8, default="waiting")
    decided_by = models.CharField(max_length=150, blank=True)
    decided = models.DateTimeField(null=True)
    used = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(state__in=("waiting", "approved", "refused", "used")), name="approval_state")]
        indexes = [models.Index(fields=["state", "asked"], name="df_approval_open")]
