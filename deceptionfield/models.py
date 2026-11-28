from .pack_models import PackInstallation
from django.conf import settings
from django.db import models
from django.utils import timezone

from .microsoft_models import MicrosoftEvidence, MicrosoftPlacement
from .gcp_models import GcpAuditEvent, GcpAuditSource


class LoginWindow(models.Model):
    bucket = models.PositiveIntegerField(primary_key=True)
    epoch_window = models.BigIntegerField()
    attempts = models.PositiveIntegerField()


class Site(models.Model):
    name = models.SlugField(primary_key=True)
    quota = models.PositiveIntegerField(default=250000)


class RetentionReceipt(models.Model):
    site = models.ForeignKey(Site, on_delete=models.PROTECT)
    executed_at = models.DateTimeField(default=timezone.now)
    cutoff = models.DateTimeField()
    days = models.PositiveIntegerField()
    database_role = models.CharField(max_length=63)
    observations_deleted = models.PositiveBigIntegerField()


class WorkspacePreference(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    workspace = models.CharField(max_length=16)
    site = models.CharField(max_length=63, blank=True)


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
    bootstrap_hash = models.CharField(max_length=64, unique=True, null=True)
    bootstrap_expires = models.DateTimeField(null=True)
    group = models.SlugField(default="default")
    desired = models.ForeignKey("Revision", null=True, on_delete=models.PROTECT, related_name="+")
    generation = models.PositiveIntegerField(default=0)
    retired = models.BooleanField(default=False)
    seen = models.DateTimeField(null=True)
    report = models.JSONField(default=dict)


class SensorUsage(models.Model):
    """PostgreSQL maintains the retained count for all observation writers."""
    sensor = models.OneToOneField(Sensor, primary_key=True, on_delete=models.CASCADE)
    retained = models.PositiveBigIntegerField()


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
    peer = models.GenericIPAddressField(null=True)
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

    class Meta:
        unique_together = ("sensor","event_id")
        constraints = [models.CheckConstraint(condition=models.Q(peer__isnull=False) | models.Q(provenance="microsoft-audit"), name="df_observed_peer")]
        indexes = [models.Index(fields=["sensor","lineage","observed"], condition=models.Q(lineage__isnull=False),
                                name="rf_lineage_events")]


class ObservationEnvelope(models.Model):
    observation = models.OneToOneField(Observation, primary_key=True, on_delete=models.CASCADE, related_name="envelope")
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT, db_index=False)
    boot_id = models.UUIDField()
    sequence = models.PositiveBigIntegerField()
    clock_quality = models.CharField(max_length=16)
    digest = models.CharField(max_length=64)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor", "boot_id", "sequence"], name="rf_sensor_event_position")]


class Finding(models.Model):
    evidence = models.OneToOneField(Observation, on_delete=models.CASCADE)
    title = models.CharField(max_length=120)
    reason = models.TextField()
    rule = models.SlugField()
    version = models.PositiveIntegerField(default=1)
    disposition = models.CharField(max_length=16, default="open")


class JiraCase(models.Model):
    finding = models.OneToOneField(Finding, primary_key=True, on_delete=models.CASCADE)
    host = models.CharField(max_length=128)
    cloud_id = models.UUIDField()
    project = models.CharField(max_length=32)
    actor = models.CharField(max_length=150)
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    marker = models.CharField(max_length=80)
    attempted = models.DateTimeField(null=True)
    state = models.CharField(max_length=16, default="requested")
    issue_id = models.CharField(max_length=32, blank=True)
    issue_key = models.CharField(max_length=64, blank=True)
    remote_status = models.CharField(max_length=120, blank=True)
    checked = models.DateTimeField(null=True)
    reason = models.CharField(max_length=180, blank=True)
    generation = models.PositiveBigIntegerField(default=0)

    class Meta:
        indexes = [models.Index(fields=["state", "checked"], name="rf_jira_ready")]


class JiraCaseAudit(models.Model):
    link = models.ForeignKey(JiraCase, on_delete=models.CASCADE)
    at = models.DateTimeField(default=timezone.now)
    actor = models.CharField(max_length=150)
    generation = models.PositiveBigIntegerField()
    state = models.CharField(max_length=16)
    issue_key = models.CharField(max_length=64, blank=True)


class Review(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    reason = models.CharField(max_length=40, default="", db_default="")
    disposition = models.CharField(max_length=16)
    at = models.DateTimeField(default=timezone.now)


class Delivery(models.Model):
    target = models.ForeignKey("DestinationRevision", null=True, on_delete=models.PROTECT)
    evidence = models.ForeignKey(Observation, on_delete=models.CASCADE)
    destination = models.SlugField()
    state = models.CharField(max_length=20, default="queued")
    attempts = models.PositiveIntegerField(default=0)
    due = models.DateTimeField(default=timezone.now, db_index=True)
    reason = models.CharField(max_length=120, blank=True)
    acknowledged = models.DateTimeField(null=True)
    verified = models.DateTimeField(null=True)
    receipt = models.JSONField(null=True)

    class Meta:
        unique_together = ("destination","evidence")
        indexes = [models.Index(fields=["destination", "due", "id"],
                                condition=models.Q(state__in=["queued", "delayed", "leased"]),
                                name="rf_delivery_ready"),
                   models.Index(fields=["destination","due"], condition=models.Q(state__in=["written","acknowledged"]),
                                name="rf_completed_window")]


class Replay(models.Model):
    delivery = models.ForeignKey(Delivery,on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)
    previous_reason = models.CharField(max_length=120)


class ArchiveStream(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    identity = models.CharField(max_length=100)
    position = models.PositiveBigIntegerField()
    anchor = models.CharField(max_length=64)
    pending_ids = models.JSONField(default=list)
    pending_bytes = models.BinaryField(default=bytes)


class ArchiveLegacyHold(models.Model):
    delivery = models.OneToOneField(Delivery, on_delete=models.CASCADE, primary_key=True)


class ArchiveReceipt(models.Model):
    stream = models.ForeignKey(ArchiveStream, on_delete=models.PROTECT)
    delivery = models.ForeignKey(Delivery, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["stream", "delivery"], name="rf_archive_delivery_once")]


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
    authorized_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name='+')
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


class IntelReapproval(models.Model):
    approval = models.ForeignKey(IntelApproval, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(auto_now_add=True)


class RuntimeRevision(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    profile = models.JSONField()
    actor = models.CharField(max_length=150)
    created = models.DateTimeField(auto_now_add=True)

class DestinationRevision(models.Model):
    site = models.ForeignKey(Site, on_delete=models.PROTECT)
    name = models.SlugField()
    profile = models.SlugField()
    config = models.JSONField()
    enabled = models.BooleanField()
    actor = models.CharField(max_length=150)
    created = models.DateTimeField(auto_now_add=True)


class DestinationProbe(models.Model):
    authorized_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name='+')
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
        constraints = [models.UniqueConstraint(fields=["sensor","destination","minute"], name="rf_sample_minute")]
        indexes = [models.Index(fields=["minute"])]

class SearchRequest(models.Model):
    authority = models.CharField(max_length=16, default='user')
    route_digest = models.CharField(max_length=64, default='')
    authorized_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name='+')
    attempts = models.PositiveSmallIntegerField(default=0, db_default=0)
    due = models.DateTimeField(null=True)
    delivery = models.ForeignKey(Delivery, on_delete=models.CASCADE)
    actor = models.CharField(max_length=150)
    requested = models.DateTimeField(auto_now_add=True)
    completed = models.DateTimeField(null=True)
    result = models.CharField(max_length=100, blank=True)
class CaseUpdate(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE)
    previous = models.PositiveBigIntegerField()
    actor = models.CharField(max_length=150)
    at = models.DateTimeField(default=timezone.now)
    team = models.CharField(max_length=120)
    reference = models.CharField(max_length=120, blank=True)
    state = models.CharField(max_length=16)
    next_action = models.CharField(max_length=240)
    closure_reason = models.CharField(max_length=240, blank=True)
    accepted = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["finding", "previous"], name="rf_case_transition")]


class EvidenceHold(models.Model):
    finding = models.OneToOneField(Finding, on_delete=models.CASCADE)
    until = models.DateTimeField()
    reason = models.CharField(max_length=240)
    actor = models.CharField(max_length=150)


class PlacementCheck(models.Model):
    revision = models.ForeignKey(Revision, on_delete=models.CASCADE)
    placement = models.SlugField()
    location = models.CharField(max_length=120)
    source = models.CharField(max_length=120)
    result = models.CharField(max_length=16)
    checked = models.DateTimeField(default=timezone.now)
    expires = models.DateTimeField()
    actor = models.CharField(max_length=150)
    acknowledged = models.DateTimeField(null=True)
    acknowledged_by = models.CharField(max_length=150, blank=True)

    class Meta:
        indexes = [models.Index(fields=["revision", "placement", "location", "-id"], name="rf_placement_check")]


class IndexWindow(models.Model):
    missing_event = models.UUIDField(null=True)
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    start = models.DateTimeField()
    end = models.DateTimeField()
    checked = models.DateTimeField(default=timezone.now)
    expected = models.PositiveIntegerField()
    indexed = models.PositiveIntegerField()
    missing = models.PositiveIntegerField()
    unexpected = models.PositiveIntegerField()
    duplicates = models.PositiveIntegerField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["site", "start", "end"], name="rf_index_interval")]


class NetworkLabelSet(models.Model):
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    name = models.CharField(max_length=80)
    digest = models.CharField(max_length=64)
    entries = models.JSONField()
    enabled = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["site","digest"], name="rf_label_revision"),
            models.UniqueConstraint(fields=["site"], condition=models.Q(enabled=True), name="rf_one_active_label_set"),
        ]


class ApiMutation(models.Model):
    sensor = models.ForeignKey(Sensor, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    key = models.CharField(max_length=64)
    fingerprint = models.CharField(max_length=64)
    correlation = models.UUIDField(unique=True)
    result = models.JSONField()
    at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor", "actor", "key"], name="rf_mutation_request")]
