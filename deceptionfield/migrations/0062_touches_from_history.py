"""When each decoy was last touched, from the observations an install still has (touches.py)."""
from django.db import migrations


def fill(apps, schema_editor):
    Observation, DecoyTouch = (apps.get_model("deceptionfield", name) for name in ("Observation", "DecoyTouch"))
    newest = (Observation.objects.filter(exception="", provenance="sensor").exclude(sensor__credential__startswith="!")
              .order_by("sensor", "listener", "placement", "-observed").distinct("sensor", "listener", "placement")
              .select_related("revision").only("sensor_id", "listener", "placement", "observed", "peer", "revision__manifest"))
    rows = {}
    for obs in newest.iterator(chunk_size=500):
        listener = next((row for row in obs.revision.manifest.get("listeners", []) if row.get("id") == obs.listener), {})
        decoy = obs.placement if listener.get("protocol") == "file" and obs.placement else obs.listener
        held = rows.get((obs.sensor_id, decoy))
        if held is None or obs.observed > held.last:
            rows[obs.sensor_id, decoy] = DecoyTouch(sensor_id=obs.sensor_id, decoy=decoy, last=obs.observed, peer=obs.peer)
    DecoyTouch.objects.bulk_create(rows.values(), batch_size=1000, ignore_conflicts=True)


class Migration(migrations.Migration):

    dependencies = [("deceptionfield", "0061_release_0_2_5")]

    operations = [migrations.RunPython(fill, migrations.RunPython.noop)]
