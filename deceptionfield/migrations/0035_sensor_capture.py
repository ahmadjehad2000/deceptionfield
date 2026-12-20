from django.db import migrations, models


class Migration(migrations.Migration):
    """A sensor's capture level. Null follows the host's [capture] default, research unless it says standard,
    so every sensor of an upgraded manager captures for research until an operator says otherwise."""

    dependencies = [
        ('deceptionfield', '0034_observation_detail'),
    ]

    operations = [
        migrations.AddField(
            model_name='sensor',
            name='capture',
            field=models.CharField(blank=True, max_length=8, null=True),
        ),
        migrations.AddConstraint(
            model_name='sensor',
            constraint=models.CheckConstraint(condition=models.Q(('capture__isnull', True), ('capture__in', ('standard', 'research')), _connector='OR'), name='sensor_capture_level'),
        ),
    ]
