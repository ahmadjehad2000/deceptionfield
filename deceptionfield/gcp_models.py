"""Manager-owned sources with operator-approved project to site bindings."""
from django.db import models


class GcpAuditSource(models.Model):
    site = models.ForeignKey("deceptionfield.Site", on_delete=models.PROTECT)
    project = models.CharField(max_length=30, unique=True)
    start = models.DateTimeField()
    through = models.DateTimeField()
    window_end = models.DateTimeField(null=True)
    page = models.TextField(blank=True)
    generation = models.PositiveBigIntegerField(default=0)
    last_success = models.DateTimeField(null=True)
    last_error = models.CharField(max_length=48, blank=True)
    last_attempt = models.DateTimeField(null=True)
    retry_after = models.DateTimeField(null=True)


class GcpAuditEvent(models.Model):
    source = models.ForeignKey(GcpAuditSource, on_delete=models.PROTECT)
    entry_id = models.CharField(max_length=64)
    insert_id = models.CharField(max_length=512)
    observed_text = models.CharField(max_length=40)
    observed = models.DateTimeField()
    received = models.DateTimeField()
    ingested = models.DateTimeField(auto_now_add=True)
    service = models.CharField(max_length=192)
    method = models.CharField(max_length=256)
    status_code = models.IntegerField()
    projection_sha256 = models.CharField(max_length=64)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("source", "entry_id"), name="df_gcp_event_source_id")]
        indexes = [models.Index(fields=("source", "-received"), name="df_gcp_source_received")]
