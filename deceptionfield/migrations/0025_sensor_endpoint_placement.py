from django.db import migrations, models


def mark_placed(apps, schema_editor):
    """A sensor any of whose revisions had a file listener has had its endpoint items placed."""
    Sensor = apps.get_model("deceptionfield", "Sensor")
    Revision = apps.get_model("deceptionfield", "Revision")
    placed = Revision.objects.filter(manifest__listeners__contains=[{"protocol": "file"}]).values("sensor_id")
    Sensor.objects.filter(pk__in=placed).update(endpoint_placement="placed")


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0024_observation_actor'),
    ]

    operations = [
        migrations.AddField(
            model_name='sensor',
            name='endpoint_placement',
            field=models.CharField(choices=[('none', 'None'), ('placed', 'Placed')], db_default='none', default='none', max_length=8),
        ),
        migrations.RunPython(mark_placed, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name='sensor',
            constraint=models.CheckConstraint(condition=models.Q(('endpoint_placement__in', ('none', 'placed'))), name='sensor_endpoint_placement_state'),
        ),
    ]
