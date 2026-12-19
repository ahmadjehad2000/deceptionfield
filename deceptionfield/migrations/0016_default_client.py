import django.db.models.deletion
from django.db import migrations, models


def attach_default_client(apps, schema_editor):
    Organization = apps.get_model("deceptionfield", "Organization")
    Client = apps.get_model("deceptionfield", "Client")
    Site = apps.get_model("deceptionfield", "Site")
    organization, _ = Organization.objects.get_or_create(
        pk="default", defaults={"name": "Default organization", "mode": "single"})
    client, created = Client.objects.get_or_create(
        pk="default", defaults={"organization": organization, "name": "Default client"})
    attached = Site.objects.filter(client__isnull=True).update(client=client)
    if created or attached:
        # Existing sites keep their own quotas; the client quota must not be the tighter limit, or ingest halts on upgrade.
        total = Site.objects.filter(client=client).aggregate(total=models.Sum("quota", default=0))["total"]
        client.quota = max(1_000_000, total)
        client.save(update_fields=["quota"])
    # Fire deferred FK checks now so the AlterField below does not hit pending trigger events.
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


def detach_clients(apps, schema_editor):
    apps.get_model("deceptionfield", "Site").objects.update(client=None)
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


class Migration(migrations.Migration):
    atomic = True

    dependencies = [
        ("deceptionfield", "0015_organization_client"),
    ]

    operations = [
        migrations.RunPython(attach_default_client, detach_clients),
        migrations.AlterField(
            model_name="site",
            name="client",
            field=models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to="deceptionfield.client"),
        ),
    ]
