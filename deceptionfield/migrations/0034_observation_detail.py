from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0033_ai_agent_tripwires'),
    ]

    operations = [
        migrations.AddField(
            model_name='observation',
            name='detail',
            field=models.JSONField(blank=True, null=True),
        ),
    ]
