from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("deceptionfield", "0065_password_index"),
    ]

    operations = [
        migrations.AddField(
            model_name="approval",
            name="changes",
            field=models.JSONField(default=list),
        ),
    ]
