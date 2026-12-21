"""Wrong passwords on /login/, for the sign-in throttle (API-663)."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0054_repair_destination_secrets")]

    operations = [
        migrations.CreateModel(
            name="SignInFailure",
            fields=[
                ("key", models.CharField(max_length=220, primary_key=True, serialize=False)),
                ("failures", models.PositiveIntegerField(default=0)),
                ("since", models.DateTimeField(db_index=True)),
                ("locked_until", models.DateTimeField(null=True)),
            ],
        ),
    ]
