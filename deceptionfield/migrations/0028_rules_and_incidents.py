"""Rule severity on every finding; finding states open, acknowledged, resolved; incidents.

Unreleased: later 3A steps add their operations to this migration rather than a new one.
The rule data below is a frozen copy of `rules.RULES` as of this migration; do not import `rules`.
"""
import logging
from datetime import timedelta

import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models
from django.utils import timezone

log = logging.getLogger(__name__)

SEVERITIES = ("low", "medium", "high", "critical")
RULE_SEVERITY = {
    "restricted-retrieval": "high",
    "expired-reference": "medium",
    "restricted-file-opened": "high",
    "decoy-drift": "critical",
    "canary-token-triggered": "high",
}


def check_now(schema_editor):
    """Fire the deferred foreign-key checks queued by the updates, so the ALTER TABLEs after them can run."""
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


def backfill_severity(apps, schema_editor):
    """Findings were added at `medium`; set each known rule's severity. Unknown rules stay `medium`, logged."""
    Finding = apps.get_model("deceptionfield", "Finding")
    for slug, severity in RULE_SEVERITY.items():
        Finding.objects.filter(rule=slug).update(severity=severity)
    unknown = (Finding.objects.exclude(rule__in=RULE_SEVERITY).values("rule")
               .annotate(n=models.Count("pk")).order_by("rule"))
    for row in unknown:
        log.warning("0028: %d findings with unknown rule '%s' left at medium", row["n"], row["rule"])
    check_now(schema_editor)


STATES = ("open", "acknowledged", "resolved")
EVENTS = ("acknowledge", "resolve", "reopen")
RESOLVE_REASONS = ("benign", "expected", "contained", "false-positive", "duplicate")
# Earlier releases wrote `open` and `reviewed`; anything else is mapped to open and logged.
STATE_OF = {"open": "open", "reviewed": "acknowledged"}
EVENT_OF = {"open": "reopen", "acknowledged": "acknowledge"}


def map_dispositions(apps, schema_editor):
    Finding, Review = apps.get_model("deceptionfield", "Finding"), apps.get_model("deceptionfield", "Review")
    for model, noun in ((Finding, "findings"), (Review, "reviews")):
        unknown = (model.objects.exclude(disposition__in=STATE_OF).values("disposition")
                   .annotate(n=models.Count("pk")).order_by("disposition"))
        for row in unknown:
            log.warning("0028: %d %s with disposition '%s' mapped to open", row["n"], noun, row["disposition"])
        model.objects.exclude(disposition__in=STATE_OF).update(disposition="open")
        model.objects.filter(disposition="reviewed").update(disposition="acknowledged")
    for state, event in EVENT_OF.items():
        Review.objects.filter(disposition=state).update(event=event)
    check_now(schema_editor)


def unmap_dispositions(apps, schema_editor):
    """Back to the earlier states: acknowledged and resolved are both `reviewed`; resolve reasons are lost."""
    for name in ("Finding", "Review"):
        apps.get_model("deceptionfield", name).objects.filter(
            disposition__in=("acknowledged", "resolved")).update(disposition="reviewed")
    check_now(schema_editor)


# Frozen copies of rules.RULES (group_by), rules.JOIN_WINDOW and states.SOURCE_KINDS as of this migration.
RULE_GROUP = {
    "restricted-retrieval": "peer",
    "expired-reference": "peer",
    "restricted-file-opened": "host",
    "decoy-drift": "host",
    "canary-token-triggered": "peer",
}
JOIN_WINDOW = timedelta(hours=6)
SOURCE_KINDS = ("peer", "host")


BATCH = 1000


def backfill_incidents(apps, schema_editor):
    """Group every existing finding into an incident, in observation order, in one pass with bounded memory.

    No finding is resolved before 0028, so only the join window applies. An incident is `acknowledged` (at
    migration time) only if every one of its findings is: an acknowledgement nobody gave is never claimed. A
    partly acknowledged incident stays `open` and keeps its acknowledged findings as they are. No audit events;
    the counts are logged. Writes are flushed every BATCH findings, and a source whose incident can no longer be
    joined (the walk has passed its join window) is forgotten, so memory holds only live sources and one batch."""
    Finding, Incident = apps.get_model("deceptionfield", "Finding"), apps.get_model("deceptionfield", "Incident")
    now = timezone.now()
    current, touched, links = {}, {}, []  # Source key -> incident; incidents changed since the last flush; links.
    counts = {"incidents": 0, "findings": 0}

    def flush(observed):
        for incident in touched.values():
            acknowledged = incident.acknowledged_count == incident.finding_count
            incident.state, incident.acknowledged_at = ("acknowledged", now) if acknowledged else ("open", None)
        # Parents first: the constraints are immediate from here on (check_now above).
        Incident.objects.bulk_create([i for i in touched.values() if i.pk is None], batch_size=BATCH)
        Incident.objects.bulk_update([i for i in touched.values() if not i.created_now],
                                     ["last_seen", "severity", "state", "acknowledged_at"], batch_size=BATCH)
        Finding.objects.bulk_update([Finding(pk=pk, incident_id=incident.pk) for pk, incident in links],
                                    ["incident"], batch_size=BATCH)
        for incident in touched.values():
            incident.created_now = False
        touched.clear()
        links.clear()
        if observed is not None:
            for key in [k for k, i in current.items() if observed >= i.last_seen + JOIN_WINDOW]:
                del current[key]

    rows = (Finding.objects.order_by("evidence__observed", "pk")
            .values_list("pk", "rule", "disposition", "severity", "evidence__observed", "evidence__peer",
                         "evidence__sensor_id", "evidence__actor", "evidence__sensor__site_id",
                         "evidence__sensor__site__client_id")
            .iterator(chunk_size=5000))
    for pk, rule, disposition, severity, observed, peer, sensor, actor, site, client in rows:
        if RULE_GROUP.get(rule, "peer") == "peer":  # A rule unknown to 3A groups by peer, like incidents.source_of.
            key = (site, "peer", peer, "")
        else:
            key = (site, "host", sensor, str((actor or {}).get("user", ""))[:120])
        incident = current.get(key)
        if incident is None or observed >= incident.last_seen + JOIN_WINDOW:
            incident = current[key] = Incident(client_id=client, site_id=site, source_kind=key[1], source=key[2],
                                               source_user=key[3], severity=severity, opened=observed,
                                               last_seen=observed, created=now)
            incident.created_now, incident.finding_count, incident.acknowledged_count = True, 0, 0
            counts["incidents"] += 1
        incident.last_seen = max(incident.last_seen, observed)
        if SEVERITIES.index(severity) > SEVERITIES.index(incident.severity):
            incident.severity = severity
        incident.finding_count += 1
        incident.acknowledged_count += disposition == "acknowledged"
        touched[id(incident)] = incident
        links.append((pk, incident))
        counts["findings"] += 1
        if len(links) >= BATCH:
            flush(observed)
    flush(None)
    log.info("0028: %d incidents for %d findings", counts["incidents"], counts["findings"])
    check_now(schema_editor)


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0027_canary_tokens'),
    ]

    operations = [
        migrations.AddField(
            model_name='finding',
            name='severity',
            field=models.CharField(choices=[('low', 'Low'), ('medium', 'Medium'), ('high', 'High'), ('critical', 'Critical')], default='medium', max_length=8),
            preserve_default=False,
        ),
        migrations.RunPython(backfill_severity, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name='finding',
            constraint=models.CheckConstraint(condition=models.Q(('severity__in', SEVERITIES)), name='finding_severity'),
        ),
        # Finding states.
        migrations.AlterField(
            model_name='finding',
            name='disposition',
            field=models.CharField(choices=[('open', 'Open'), ('acknowledged', 'Acknowledged'), ('resolved', 'Resolved')], default='open', max_length=16),
        ),
        migrations.AddField(
            model_name='finding',
            name='resolution',
            field=models.CharField(blank=True, default='', max_length=16),
        ),
        migrations.AddField(
            model_name='review',
            name='event',
            field=models.CharField(default='reopen', max_length=12),
            preserve_default=False,
        ),
        migrations.RunPython(map_dispositions, unmap_dispositions),
        migrations.AddConstraint(
            model_name='finding',
            constraint=models.CheckConstraint(condition=models.Q(('disposition__in', STATES)), name='finding_disposition_state'),
        ),
        migrations.AddConstraint(
            model_name='finding',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('disposition', 'resolved'), ('resolution__in', RESOLVE_REASONS)), models.Q(models.Q(('disposition', 'resolved'), _negated=True), ('resolution', '')), _connector='OR'), name='finding_resolution_matches_state'),
        ),
        migrations.AddConstraint(
            model_name='review',
            constraint=models.CheckConstraint(condition=models.Q(('event__in', EVENTS)), name='review_event'),
        ),
        migrations.AddConstraint(
            model_name='review',
            constraint=models.CheckConstraint(condition=models.Q(('disposition__in', STATES)), name='review_state'),
        ),
        migrations.AddConstraint(
            model_name='review',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('event', 'resolve'), _negated=True), ('reason__in', RESOLVE_REASONS), _connector='OR'), name='review_resolve_reason'),
        ),
        migrations.AddConstraint(
            model_name='review',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('disposition', 'acknowledged'), ('event', 'acknowledge')), models.Q(('disposition', 'resolved'), ('event', 'resolve')), models.Q(('disposition', 'open'), ('event', 'reopen')), _connector='OR'), name='review_event_matches_state'),
        ),
        # Incidents.
        migrations.CreateModel(
            name='Incident',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('source_kind', models.CharField(choices=[('peer', 'Peer'), ('host', 'Host')], max_length=4)),
                ('source', models.CharField(max_length=255)),
                ('source_user', models.CharField(blank=True, max_length=120)),
                ('state', models.CharField(choices=[('open', 'Open'), ('acknowledged', 'Acknowledged'), ('resolved', 'Resolved')], default='open', max_length=16)),
                ('resolution', models.CharField(blank=True, default='', max_length=16)),
                ('severity', models.CharField(choices=[('low', 'Low'), ('medium', 'Medium'), ('high', 'High'), ('critical', 'Critical')], max_length=8)),
                ('opened', models.DateTimeField()),
                ('last_seen', models.DateTimeField()),
                ('acknowledged_at', models.DateTimeField(null=True)),
                ('resolved_at', models.DateTimeField(null=True)),
                ('reopened', models.PositiveIntegerField(default=0)),
                ('created', models.DateTimeField(default=django.utils.timezone.now)),
                ('client', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='deceptionfield.client')),
                ('site', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='deceptionfield.site')),
            ],
        ),
        migrations.CreateModel(
            name='IncidentMove',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('event', models.CharField(max_length=12)),
                ('state', models.CharField(max_length=16)),
                ('reason', models.CharField(blank=True, default='', max_length=16)),
                ('actor', models.CharField(max_length=150)),
                ('at', models.DateTimeField(default=django.utils.timezone.now)),
                ('incident', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='moves', to='deceptionfield.incident')),
            ],
        ),
        migrations.AddIndex(
            model_name='incident',
            index=models.Index(models.F('site'), models.F('source_kind'), models.F('source'), models.F('source_user'), models.OrderBy(models.F('id'), descending=True), name='df_incident_source'),
        ),
        migrations.AddIndex(
            model_name='incident',
            index=models.Index(fields=['client', 'state'], name='df_incident_client'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(('state__in', STATES)), name='incident_state'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(('severity__in', SEVERITIES)), name='incident_severity'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(('source_kind__in', SOURCE_KINDS)), name='incident_source_kind'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('resolution__in', RESOLVE_REASONS), ('state', 'resolved')), models.Q(models.Q(('state', 'resolved'), _negated=True), ('resolution', '')), _connector='OR'), name='incident_resolution_matches_state'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('acknowledged_at__isnull', True), ('resolved_at__isnull', True), ('state', 'open')), models.Q(('acknowledged_at__isnull', False), ('resolved_at__isnull', True), ('state', 'acknowledged')), models.Q(('resolved_at__isnull', False), ('state', 'resolved')), _connector='OR'), name='incident_stamps_match_state'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('source_kind', 'peer'), _negated=True), ('source_user', ''), _connector='OR'), name='incident_peer_has_no_user'),
        ),
        migrations.AddConstraint(
            model_name='incident',
            constraint=models.CheckConstraint(condition=models.Q(('last_seen__gte', models.F('opened'))), name='incident_seen_order'),
        ),
        migrations.AddConstraint(
            model_name='incidentmove',
            constraint=models.CheckConstraint(condition=models.Q(('event__in', EVENTS)), name='incidentmove_event'),
        ),
        migrations.AddConstraint(
            model_name='incidentmove',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('event', 'resolve'), ('reason__in', RESOLVE_REASONS)), models.Q(models.Q(('event', 'resolve'), _negated=True), ('reason', '')), _connector='OR'), name='incidentmove_resolve_reason'),
        ),
        migrations.AddConstraint(
            model_name='incidentmove',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('event', 'acknowledge'), ('state', 'acknowledged')), models.Q(('event', 'resolve'), ('state', 'resolved')), models.Q(('event', 'reopen'), ('state', 'open')), _connector='OR'), name='incidentmove_event_matches_state'),
        ),
        migrations.AddField(
            model_name='finding',
            name='incident',
            field=models.ForeignKey(null=True, on_delete=django.db.models.deletion.PROTECT, related_name='findings', to='deceptionfield.incident'),
        ),
        migrations.RunPython(backfill_incidents, migrations.RunPython.noop),
        migrations.AlterField(
            model_name='finding',
            name='incident',
            field=models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='findings', to='deceptionfield.incident'),
        ),
    ]
