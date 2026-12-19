"""Explicit delivery states; incident notices (two delivery subjects), destination scopes and routing.

Unreleased: later 3B steps add their operations to this migration rather than a new one.
The state names below are a frozen copy of `deliveries.STATES` as of this migration, and the notice events and
types frozen copies of `notify.NOTICE_EVENTS` and `notify.NOTICE_TYPES`, and the ticket states of
`psa.TICKET_STATES`; do not import those modules.
"""
import logging
import uuid

import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models

log = logging.getLogger(__name__)

# The six states the code wrote before 0029; any other is rejected and logged.
STATES = ("queued", "leased", "written", "acknowledged", "delayed", "rejected")
UNKNOWN_REASON = "Unknown state before 0029"
NOTICE_EVENTS = ("opened", "raised", "reopened", "acknowledged", "resolved")
NOTICE_TYPES = ("webhook", "slack", "teams", "email", "pagerduty", "opsgenie", "syslog", "splunk_hec", "connectwise",
                "autotask", "halopsa")
MODES = ("inherit", "override", "off")
TICKET_STATES = ("creating", "open", "closed", "failed")  # Frozen copy of psa.TICKET_STATES.


def check_now(schema_editor):
    """Fire the deferred foreign-key checks queued by the updates, so the ALTER TABLEs after them can run."""
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


def map_states(apps, schema_editor):
    """Bring every delivery in line with the constraints added below; each fix is logged with its count."""
    Delivery = apps.get_model("deceptionfield", "Delivery")
    unknown = (Delivery.objects.exclude(state__in=STATES).values("state")
               .annotate(n=models.Count("pk")).order_by("state"))
    for row in unknown:
        log.warning("0029: %d deliveries with state '%s' rejected", row["n"], row["state"])
    Delivery.objects.exclude(state__in=STATES).update(state="rejected", reason=UNKNOWN_REASON)
    fixes = (
        ("acknowledged without a stamp stamped at their due time",
         Delivery.objects.filter(state="acknowledged", acknowledged__isnull=True), {"acknowledged": models.F("due")}),
        ("with a stamp outside acknowledged cleared",
         Delivery.objects.exclude(state="acknowledged").filter(acknowledged__isnull=False), {"acknowledged": None}),
        ("finished with no attempts set to 1",
         Delivery.objects.exclude(state__in=("queued", "leased")).filter(attempts=0), {"attempts": 1}),
    )
    for words, rows, fields in fixes:
        if n := rows.update(**fields):
            log.warning("0029: %d deliveries %s", n, words)
    check_now(schema_editor)


def give_uids(apps, schema_editor):
    """Each existing incident its own uid, before the column becomes unique: one statement (gen_random_uuid is
    built into PostgreSQL 13 and later; Django 5.2 needs 14)."""
    table = schema_editor.quote_name(apps.get_model("deceptionfield", "Incident")._meta.db_table)
    schema_editor.execute(f"UPDATE {table} SET uid = gen_random_uuid() WHERE uid IS NULL")


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0028_rules_and_incidents'),
    ]

    operations = [
        migrations.RunPython(map_states, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.CheckConstraint(condition=models.Q(('state__in', STATES)), name='delivery_state'),
        ),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('acknowledged__isnull', False), ('state', 'acknowledged')), models.Q(models.Q(('state', 'acknowledged'), _negated=True), ('acknowledged__isnull', True)), _connector='OR'), name='delivery_acknowledged_matches_state'),
        ),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.CheckConstraint(condition=models.Q(('state__in', ('queued', 'leased')), ('attempts__gte', 1), _connector='OR'), name='delivery_attempts_match_state'),
        ),
        # Incident.uid: added empty, filled one per row, then required and unique.
        migrations.AddField(
            model_name='incident',
            name='uid',
            field=models.UUIDField(null=True, editable=False),
        ),
        migrations.RunPython(give_uids, migrations.RunPython.noop),
        migrations.AlterField(
            model_name='incident',
            name='uid',
            field=models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
        ),
        # Two delivery subjects: observation records (as before) and incident notices.
        migrations.AlterUniqueTogether(
            name='delivery',
            unique_together=set(),
        ),
        migrations.AddField(
            model_name='delivery',
            name='kind',
            field=models.CharField(default='record', max_length=6),
        ),
        migrations.AlterField(
            model_name='delivery',
            name='evidence',
            field=models.ForeignKey(null=True, on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.observation'),
        ),
        migrations.AddField(
            model_name='delivery',
            name='incident',
            field=models.ForeignKey(null=True, on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.incident'),
        ),
        migrations.AddField(
            model_name='delivery',
            name='event',
            field=models.CharField(blank=True, max_length=12),
        ),
        migrations.AddField(
            model_name='delivery',
            name='sequence',
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='delivery',
            name='snapshot',
            field=models.JSONField(null=True),
        ),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('event', ''), ('evidence__isnull', False), ('incident__isnull', True), ('kind', 'record'), ('sequence', 0), ('snapshot__isnull', True)), models.Q(('event__in', NOTICE_EVENTS), ('evidence__isnull', True), ('incident__isnull', False), ('kind', 'notice'), ('snapshot__isnull', False)), _connector='OR'), name='delivery_subject'),
        ),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.UniqueConstraint(condition=models.Q(('kind', 'record')), fields=('destination', 'evidence'), name='delivery_record_unique'),
        ),
        migrations.AddConstraint(
            model_name='delivery',
            constraint=models.UniqueConstraint(condition=models.Q(('kind', 'notice')), fields=('destination', 'incident', 'event', 'sequence'), name='delivery_notice_unique'),
        ),
        # Destination scopes: today's revisions are site scope.
        migrations.AddField(
            model_name='destinationrevision',
            name='scope',
            field=models.CharField(default='site', max_length=6),
        ),
        migrations.AlterField(
            model_name='destinationrevision',
            name='site',
            field=models.ForeignKey(null=True, on_delete=django.db.models.deletion.PROTECT, to='deceptionfield.site'),
        ),
        migrations.AddField(
            model_name='destinationrevision',
            name='client',
            field=models.ForeignKey(null=True, on_delete=django.db.models.deletion.PROTECT, to='deceptionfield.client'),
        ),
        migrations.AddField(
            model_name='destinationrevision',
            name='options',
            field=models.JSONField(default=dict),
        ),
        migrations.AddConstraint(
            model_name='destinationrevision',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('client__isnull', True), ('scope', 'site'), ('site__isnull', False)), models.Q(('client__isnull', False), ('scope', 'client'), ('site__isnull', True)), models.Q(('client__isnull', True), ('scope', 'org'), ('site__isnull', True)), _connector='OR'), name='destinationrevision_scope'),
        ),
        migrations.CreateModel(
            name='ClientRouting',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('client', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.client')),
                ('type', models.CharField(max_length=16)),
                ('mode', models.CharField(default='inherit', max_length=8)),
            ],
            options={
                'constraints': [
                    models.UniqueConstraint(fields=('client', 'type'), name='clientrouting_unique'),
                    models.CheckConstraint(condition=models.Q(('mode__in', MODES)), name='clientrouting_mode'),
                    models.CheckConstraint(condition=models.Q(('type__in', NOTICE_TYPES)), name='clientrouting_type'),
                ],
            },
        ),
        # PSA tickets: one per (destination, incident).
        migrations.CreateModel(
            name='PsaTicket',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('destination', models.SlugField()),
                ('incident', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.incident')),
                ('external_id', models.CharField(blank=True, default='', max_length=64)),
                ('state', models.CharField(default='creating', max_length=10)),
                ('reason', models.CharField(blank=True, default='', max_length=120)),
                ('created', models.DateTimeField(default=django.utils.timezone.now)),
                ('updated', models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={
                'constraints': [
                    models.UniqueConstraint(fields=('destination', 'incident'), name='psaticket_unique'),
                    models.CheckConstraint(condition=models.Q(('state__in', TICKET_STATES)), name='psaticket_state'),
                    models.CheckConstraint(condition=models.Q(models.Q(('state__in', ('open', 'closed')), models.Q(('external_id', ''), _negated=True)), models.Q(models.Q(('state__in', ('open', 'closed')), _negated=True), ('external_id', '')), _connector='OR'), name='psaticket_external_matches_state'),
                ],
            },
        ),
    ]
