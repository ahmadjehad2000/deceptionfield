"""0.2.7: which run of an agent uses its credential, when it was stopped, how long it may be silent, and how many
agents have to see an address before a blocklist names it. Every column has a default in the database too: an older
version, put back on this database, does not know them."""
import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0066_approval_changes")]

    operations = [
        migrations.AddField(model_name="sensor", name="runs",
                            field=models.JSONField(default=dict, db_default=models.Value({}, models.JSONField()))),
        migrations.AddField(model_name="sensor", name="left", field=models.DateTimeField(null=True, blank=True)),
        migrations.AddField(model_name="sensor", name="silent_after", field=models.PositiveSmallIntegerField(null=True, blank=True)),
        migrations.AddField(model_name="blocklist", name="min_sensors", field=models.PositiveSmallIntegerField(
            default=1, db_default=1, validators=[django.core.validators.MinValueValidator(1), django.core.validators.MaxValueValidator(10)])),
    ]
