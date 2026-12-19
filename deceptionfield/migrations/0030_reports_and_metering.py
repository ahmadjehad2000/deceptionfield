"""Usage days (metering) and monthly client reports.

Unreleased: later 3D steps add their operations to this migration rather than a new one.
The names below are frozen copies of `usage.USAGE_STATES`, `reports.REPORT_STATES` and `reports.REPORT_REASONS` as
of this migration; do not import those modules.
The index on `observation.ingested` lets the worker count a day's accepted observations without reading the table;
on a large table it takes a moment to build, and blocks ingest while it does.
"""
import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

USAGE_STATES = ("open", "closed")
REPORT_STATES = ("queued", "rendering", "ready", "failed")
REPORT_REASONS = ("Render failed", "Month not finished")


class Migration(migrations.Migration):

    dependencies = [
        ("deceptionfield", "0029_notify_and_integrate"),
    ]

    operations = [
        migrations.CreateModel(
            name="UsageDay",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("day", models.DateField()),
                ("state", models.CharField(default="open", max_length=6)),
                ("events", models.PositiveBigIntegerField(default=0)),
                ("sensors", models.PositiveIntegerField(default=0)),
                ("decoys", models.PositiveIntegerField(default=0)),
                ("tokens", models.PositiveIntegerField(default=0)),
                ("closed_at", models.DateTimeField(null=True)),
                ("client", models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to="deceptionfield.client")),
            ],
        ),
        migrations.AddConstraint(
            model_name="usageday",
            constraint=models.UniqueConstraint(fields=("client", "day"), name="usageday_unique"),
        ),
        migrations.AddConstraint(
            model_name="usageday",
            constraint=models.CheckConstraint(condition=models.Q(state__in=USAGE_STATES), name="usageday_state"),
        ),
        migrations.AddConstraint(
            model_name="usageday",
            constraint=models.CheckConstraint(
                condition=models.Q(state="closed", closed_at__isnull=False)
                | models.Q(state="open", closed_at__isnull=True), name="usageday_closed_matches_state"),
        ),
        migrations.AddIndex(
            model_name="observation",
            index=models.Index(fields=["ingested", "sensor"], name="df_observation_ingested"),
        ),
        migrations.CreateModel(
            name="ClientReport",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("month", models.DateField()),
                ("state", models.CharField(default="queued", max_length=10)),
                ("reason", models.CharField(blank=True, default="", max_length=40)),
                ("data", models.JSONField(null=True)),
                ("pdf", models.BinaryField(null=True)),
                ("sha256", models.CharField(blank=True, default="", max_length=64)),
                ("requested_by", models.CharField(blank=True, default="", max_length=150)),
                ("created", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated", models.DateTimeField(default=django.utils.timezone.now)),
                ("rendered", models.DateTimeField(null=True)),
                ("client", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="deceptionfield.client")),
            ],
        ),
        migrations.AddConstraint(
            model_name="clientreport",
            constraint=models.UniqueConstraint(fields=("client", "month"), name="clientreport_unique"),
        ),
        migrations.AddConstraint(
            model_name="clientreport",
            constraint=models.CheckConstraint(condition=models.Q(state__in=REPORT_STATES), name="clientreport_state"),
        ),
        migrations.AddConstraint(
            model_name="clientreport",
            constraint=models.CheckConstraint(condition=models.Q(month__day=1), name="clientreport_month_first_day"),
        ),
        migrations.AddConstraint(
            model_name="clientreport",
            constraint=models.CheckConstraint(
                condition=models.Q(state="ready", data__isnull=False, pdf__isnull=False, rendered__isnull=False,
                                   sha256__regex=r"^[0-9a-f]{64}$")
                | (~models.Q(state="ready") & models.Q(data__isnull=True, pdf__isnull=True, rendered__isnull=True,
                                                      sha256="")),
                name="clientreport_document_matches_state"),
        ),
        migrations.AddConstraint(
            model_name="clientreport",
            constraint=models.CheckConstraint(
                condition=models.Q(state="failed", reason__in=REPORT_REASONS)
                | (~models.Q(state="failed") & models.Q(reason="")), name="clientreport_reason_matches_state"),
        ),
    ]
