import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0032_fleet_minute_index'),
    ]

    operations = [
        migrations.CreateModel(
            name='RetentionReceipt',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('executed_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('cutoff', models.DateTimeField()),
                ('days', models.PositiveIntegerField()),
                ('database_role', models.CharField(max_length=63)),
                ('observations_deleted', models.PositiveBigIntegerField()),
                ('site', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='deceptionfield.site')),
            ],
        ),
    ]
