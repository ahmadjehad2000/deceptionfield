import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

FORWARD = """
CREATE FUNCTION rusefield_auditevent_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'rusefield_auditevent is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER rusefield_auditevent_append_only
  BEFORE UPDATE OR DELETE ON rusefield_auditevent
  FOR EACH ROW EXECUTE FUNCTION rusefield_auditevent_immutable();
"""

REVERSE = """
DROP TRIGGER rusefield_auditevent_append_only ON rusefield_auditevent;
DROP FUNCTION rusefield_auditevent_immutable();
"""


class Migration(migrations.Migration):
    dependencies = [("rusefield", "0016_default_client")]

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
                ("client", models.ForeignKey(null=True, on_delete=django.db.models.deletion.PROTECT, to="rusefield.client")),
            ],
        ),
        migrations.RunSQL(FORWARD, REVERSE),
    ]
