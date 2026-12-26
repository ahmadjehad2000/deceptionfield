from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("deceptionfield", "0064_approvals_and_rollout"),
    ]

    operations = [
        migrations.AddField(
            model_name="approval",
            name="changes",
            field=models.JSONField(default=list),
        ),
    ]
