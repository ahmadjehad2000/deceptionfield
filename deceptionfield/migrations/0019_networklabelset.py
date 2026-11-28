from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0018_workspace_preference")]
    operations = [migrations.CreateModel(
        name="NetworkLabelSet",
        fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("name", models.CharField(max_length=80)),
            ("digest", models.CharField(max_length=64)),
            ("entries", models.JSONField()),
            ("enabled", models.BooleanField(default=False)),
            ("site", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="deceptionfield.site")),
        ],
        options={"constraints": [
            models.UniqueConstraint(fields=["site", "digest"], name="rf_label_revision"),
            models.UniqueConstraint(fields=["site"], condition=models.Q(enabled=True), name="rf_one_active_label_set")
        ]},
    )]
