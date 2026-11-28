from datetime import timedelta

from django.db import models
from django.utils import timezone


class MicrosoftPlacement(models.Model):
    profile = models.SlugField(primary_key=True)
    kind = models.CharField(max_length=16)
    tenant = models.UUIDField()
    binding = models.JSONField()
    binding_key = models.CharField(max_length=64, unique=True)
    revision = models.OneToOneField("deceptionfield.Revision", on_delete=models.PROTECT)
    registered = models.DateTimeField(default=timezone.now)
    retired = models.DateTimeField(null=True)
    through = models.DateTimeField()
    window_end = models.DateTimeField(null=True)
    cursor = models.TextField(blank=True)
    cursor_history = models.JSONField(default=list)
    generation = models.PositiveBigIntegerField(default=0)
    last_success = models.DateTimeField(null=True)
    last_match = models.DateTimeField(null=True)
    verified = models.OneToOneField("deceptionfield.Observation", null=True, on_delete=models.SET_NULL)
    error = models.CharField(max_length=80, blank=True)
    retry_after = models.DateTimeField(null=True)

    @property
    def health(self):
        if self.retired:
            return "Retired"
        if self.error:
            return self.error
        if not self.last_success:
            return "Awaiting first query"
        if self.through < timezone.now() - timedelta(hours=2):
            return "Stale"
        return "Collecting"


class MicrosoftEvidence(models.Model):
    observation = models.OneToOneField("deceptionfield.Observation", on_delete=models.CASCADE, primary_key=True)
    source = models.ForeignKey(MicrosoftPlacement, on_delete=models.PROTECT)
    provider_id = models.CharField(max_length=200)
    operation = models.CharField(max_length=80)
    result = models.CharField(max_length=64)
    principal = models.CharField(max_length=256, blank=True)
    reported_ip = models.GenericIPAddressField(null=True)


class MicrosoftCoverageGap(models.Model):
    source = models.ForeignKey(MicrosoftPlacement, on_delete=models.PROTECT)
    start = models.DateTimeField()
    end = models.DateTimeField()
    recorded = models.DateTimeField(auto_now_add=True)
    actor = models.CharField(max_length=150)
