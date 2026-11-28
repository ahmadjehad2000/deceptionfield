from django.db import models


class PackInstallation(models.Model):
    sensor = models.ForeignKey("Sensor", on_delete=models.PROTECT)
    deployment = models.ForeignKey("Revision", on_delete=models.PROTECT)
    name = models.SlugField(max_length=63)
    number = models.PositiveIntegerField()
    digest = models.CharField(max_length=64)
    signer = models.CharField(max_length=64)
    signed_bytes = models.BinaryField()
    signature = models.BinaryField()
    installed = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sensor", "name", "number"], name="rf_signed_pack_revision")]
