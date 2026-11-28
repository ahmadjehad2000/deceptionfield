from django.db import migrations, models
from django.conf import settings
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0020_preserve_case_evidence")]
    operations = [
        migrations.CreateModel(
            name="JiraCase",
            fields=[
                ("finding", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE,
                    primary_key=True, serialize=False, to="deceptionfield.finding")),
                ("host", models.CharField(max_length=128)),
                ("cloud_id", models.UUIDField()),
                ("project", models.CharField(max_length=32)),
                ("actor", models.CharField(max_length=150)),
                ("approved_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL,
                    to=settings.AUTH_USER_MODEL)),
                ("marker", models.CharField(max_length=80)),
                ("attempted", models.DateTimeField(null=True)),
                ("state", models.CharField(default="requested", max_length=16)),
                ("issue_id", models.CharField(blank=True, max_length=32)),
                ("issue_key", models.CharField(blank=True, max_length=64)),
                ("remote_status", models.CharField(blank=True, max_length=120)),
                ("checked", models.DateTimeField(null=True)),
                ("reason", models.CharField(blank=True, max_length=180)),
                ("generation", models.PositiveBigIntegerField(default=0)),
            ],
            options={"indexes": [models.Index(fields=["state", "checked"], name="rf_jira_ready")]},
        ),
        migrations.CreateModel(
            name="JiraCaseAudit",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("at", models.DateTimeField(default=django.utils.timezone.now)),
                ("actor", models.CharField(max_length=150)),
                ("generation", models.PositiveBigIntegerField()),
                ("state", models.CharField(max_length=16)),
                ("issue_key", models.CharField(max_length=64, blank=True)),
                ("link", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="deceptionfield.jiracase")),
            ],
        ),
    ]
