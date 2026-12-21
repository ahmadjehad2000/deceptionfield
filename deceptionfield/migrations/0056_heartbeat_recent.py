"""The last warnings of each service, kept with its heartbeat for the diagnostics bundle (OPS-143)."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0055_signinfailure")]

    operations = [
        migrations.AddField(model_name="heartbeat", name="recent", field=models.JSONField(blank=True, default=list)),
    ]
