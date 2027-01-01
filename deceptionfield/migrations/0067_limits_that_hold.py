"""0.2.7: which run of an agent uses its credential, when it was stopped, how long it may be silent, and how many
agents have to see an address before a blocklist names it. Every column has a default in the database too: an older
version, put back on this database, does not know them."""
import django.core.validators
from django.db import migrations, models

NOTICES = ("opened", "raised", "reopened", "acknowledged", "resolved")


def subject(events):
    """delivery_subject, with the events a health delivery may have."""
    return models.CheckConstraint(name="delivery_subject", condition=(
        models.Q(kind="record", evidence__isnull=False, incident__isnull=True, event="", sequence=0, snapshot__isnull=True)
        | models.Q(kind="notice", evidence__isnull=True, incident__isnull=False, event__in=NOTICES, snapshot__isnull=False)
        | models.Q(kind="health", evidence__isnull=True, incident__isnull=True, event__in=events, snapshot__isnull=False)))


def forget(apps, schema_editor):
    apps.get_model("deceptionfield", "Delivery").objects.filter(kind="health", event="quiet").delete()


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0066_approval_changes")]

    operations = [
        migrations.AddField(model_name="sensor", name="runs",
                            field=models.JSONField(default=dict, db_default=models.Value({}, models.JSONField()))),
        migrations.AddField(model_name="sensor", name="left", field=models.DateTimeField(null=True, blank=True)),
        migrations.AddField(model_name="sensor", name="silent_after", field=models.PositiveSmallIntegerField(null=True, blank=True)),
        migrations.AddField(model_name="blocklist", name="min_sensors", field=models.PositiveSmallIntegerField(
            default=1, db_default=1, validators=[django.core.validators.MinValueValidator(1), django.core.validators.MaxValueValidator(10)])),
        # Who made the deception quieter (quiet.py) is delivered like a change of health.
        migrations.RemoveConstraint(model_name="delivery", name="delivery_subject"),
        migrations.AddConstraint(model_name="delivery", constraint=subject(("change", "heartbeat", "quiet"))),
        migrations.RunPython(migrations.RunPython.noop, forget),
    ]
