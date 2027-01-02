"""0.2.8: trails from decoy to decoy, the endless intranet, and who is behind an incident. Every column has a default in
the database too: an older version, put back on this database, does not know them. Trails are off for the clients there
are, because they change what those clients' decoys hold."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0067_limits_that_hold")]

    operations = [
        migrations.AddField(model_name="client", name="trails", field=models.BooleanField(default=False, db_default=False)),
        migrations.AddField(model_name="client", name="trails_since", field=models.DateTimeField(null=True, blank=True)),
        migrations.AddField(model_name="client", name="maze", field=models.BooleanField(default=False, db_default=False)),
        migrations.AddField(model_name="incident", name="driver",
                            field=models.JSONField(default=dict, blank=True, db_default=models.Value({}, models.JSONField()))),
    ]
