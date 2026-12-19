from django.conf import settings
from django.db import migrations, models
from django.utils import timezone


def mark_upgrades_complete(apps, schema_editor):
    """An install that already has users is an upgrade and never sees the setup wizard."""
    if apps.get_model(*settings.AUTH_USER_MODEL.split(".")).objects.exists():
        apps.get_model("deceptionfield", "Organization").objects.update(setup_completed=timezone.now())


class Migration(migrations.Migration):

    dependencies = [
        ("deceptionfield", "0018_api_token"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField("organization", "alert_channel", models.JSONField(null=True)),
        migrations.AddField("organization", "ai_provider", models.CharField(default="none", max_length=16)),
        migrations.AddField("organization", "setup_completed", models.DateTimeField(null=True)),
        migrations.AddField("organization", "setup_code_digest", models.CharField(blank=True, max_length=64)),
        migrations.AddField("organization", "setup_code_expires", models.DateTimeField(null=True)),
        migrations.RunPython(mark_upgrades_complete, migrations.RunPython.noop),
    ]
