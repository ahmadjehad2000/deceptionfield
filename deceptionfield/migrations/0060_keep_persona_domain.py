"""Keep the Windows domain a running install's decoys claim: since this version a client's placeholder name ("Default
client") no longer makes one, and an upgrade does not rename servers that someone may have seen."""
from django.db import migrations


def keep(apps, schema_editor):
    from deceptionfield import persona
    Client, Sensor = apps.get_model("deceptionfield", "Client"), apps.get_model("deceptionfield", "Sensor")
    for client in Client.objects.filter(persona_domain=""):
        before = persona.from_name(client.name)
        if before in persona.GENERIC and Sensor.objects.filter(site__client=client, retired=False).exists():
            client.persona_domain = before
            client.save(update_fields=["persona_domain"])


class Migration(migrations.Migration):

    dependencies = [("deceptionfield", "0059_updates_preferences_devices")]

    operations = [migrations.RunPython(keep, migrations.RunPython.noop)]
