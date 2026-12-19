from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    atomic = False
    dependencies = [('rusefield', '0008_evidence_intelligence')]
    operations = [
        AddIndexConcurrently(
            model_name='observation',
            index=models.Index(condition=models.Q(('lineage__isnull', False)), fields=['sensor', 'lineage', 'observed'], name='rf_lineage_events'),
        ),
    ]
