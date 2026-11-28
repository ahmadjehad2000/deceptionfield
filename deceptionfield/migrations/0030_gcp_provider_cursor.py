from django.db import migrations
from django.db.models import F


def restart_incomplete_pages(apps, schema_editor):
    source = apps.get_model("deceptionfield", "GcpAuditSource")
    # Google binds pagination to query order. Keep the partially read time
    # window and every committed event. An outdated concurrent reader is fenced.
    source.objects.using(schema_editor.connection.alias).filter(window_end__isnull=False).update(
        page="", generation=F("generation") + 1)


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0029_password_admission")]
    operations = [migrations.RunPython(restart_incomplete_pages, restart_incomplete_pages)]
