import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

FORWARD = """
CREATE FUNCTION deceptionfield_auditevent_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'deceptionfield_auditevent is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER deceptionfield_auditevent_append_only
  BEFORE UPDATE OR DELETE ON deceptionfield_auditevent
  FOR EACH ROW EXECUTE FUNCTION deceptionfield_auditevent_immutable();
"""

REVERSE = """
DROP TRIGGER deceptionfield_auditevent_append_only ON deceptionfield_auditevent;
DROP FUNCTION deceptionfield_auditevent_immutable();
"""


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0016_default_client")]

    operations = [
        migrations.CreateModel(
            name="AuditEvent",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("at", models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ("actor", models.CharField(max_length=150)),
                ("action", models.SlugField(max_length=64)),
                ("target_type", models.SlugField(max_length=40)),
                ("target_id", models.CharField(max_length=120)),
                ("detail", models.JSONField(default=dict)),
                ("client", models.ForeignKey(null=True, on_delete=django.db.models.deletion.PROTECT, to="deceptionfield.client")),
            ],
        ),
        migrations.RunSQL(FORWARD, REVERSE),
    ]
