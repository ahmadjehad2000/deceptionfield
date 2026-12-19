"""Honey cloud credentials and identities as token kinds, their counted log events, cloud connectors.

Unreleased: later 4C steps add their operations to this migration rather than a new one.
The kinds and match expressions below are frozen copies of `tripwires.KINDS` and `tripwires.MATCH` as of this
migration, and the connector types, states and reasons of `cloud.CONNECTOR_*`; do not import those modules.
"""

import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('deceptionfield', '0031_ai_layer'),
    ]

    operations = [
        migrations.CreateModel(
            name='CanaryEvent',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('event_id', models.CharField(max_length=200)),
                ('seen', models.DateTimeField(default=django.utils.timezone.now)),
            ],
        ),
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_kind',
        ),
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_response_per_kind',
        ),
        migrations.AddField(
            model_name='canarytoken',
            name='lure',
            field=models.JSONField(default=dict),
        ),
        migrations.AddField(
            model_name='canarytoken',
            name='match',
            field=models.CharField(blank=True, default='', max_length=200),
        ),
        migrations.AlterField(
            model_name='canarytoken',
            name='kind',
            field=models.CharField(choices=[('url', 'url'), ('dns', 'dns'), ('aws_key', 'aws_key'), ('azure_app', 'azure_app'), ('gcp_key', 'gcp_key'), ('entra_user', 'entra_user'), ('ad_user', 'ad_user')], max_length=10),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(('kind__in', ('url', 'dns', 'aws_key', 'azure_app', 'gcp_key', 'entra_user', 'ad_user'))), name='canarytoken_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind', 'url'), ('response__in', ('gif', 'notfound'))), models.Q(('kind__in', ('dns', 'aws_key', 'azure_app', 'gcp_key', 'entra_user', 'ad_user')), ('response', '')), _connector='OR'), name='canarytoken_response_per_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind__in', ('url', 'dns')), ('match', '')), models.Q(('kind', 'aws_key'), ('match__regex', '^AKIA[A-Z0-9]{12,60}$')), models.Q(('kind', 'azure_app'), ('match__regex', '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')), models.Q(('kind', 'gcp_key'), ('match__regex', '^[a-z0-9-]{1,64}@[a-z0-9.-]{1,120}\\.gserviceaccount\\.com$')), models.Q(('kind', 'entra_user'), ('match__regex', '^[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,120}$')), models.Q(('kind', 'ad_user'), ('match__regex', '^[a-z0-9][a-z0-9.-]{0,62}\\\\[a-z0-9._$-]{1,20}$')), _connector='OR'), name='canarytoken_match_per_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind__in', ('url', 'dns')), ('lure', {})), models.Q(('kind', 'aws_key'), ('lure__has_key', 'secret_access_key')), models.Q(('kind', 'ad_user'), ('lure__has_key', 'key')), ('kind__in', ('azure_app', 'gcp_key', 'entra_user')), _connector='OR'), name='canarytoken_lure_per_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.UniqueConstraint(condition=models.Q(('match', ''), _negated=True), fields=('kind', 'match'), name='canarytoken_match_unique'),
        ),
        migrations.AddField(
            model_name='canaryevent',
            name='token',
            field=models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.canarytoken'),
        ),
        migrations.AddIndex(
            model_name='canaryevent',
            index=models.Index(fields=['seen'], name='df_canary_event_seen'),
        ),
        migrations.AddConstraint(
            model_name='canaryevent',
            constraint=models.UniqueConstraint(fields=('token', 'event_id'), name='canaryevent_unique'),
        ),
        migrations.AddConstraint(
            model_name='canaryevent',
            constraint=models.CheckConstraint(condition=models.Q(('event_id', ''), _negated=True), name='canaryevent_id_not_blank'),
        ),
        migrations.CreateModel(
            name='CloudConnector',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('name', models.SlugField(unique=True)),
                ('type', models.CharField(max_length=8)),
                ('state', models.CharField(default='new', max_length=10)),
                ('reason', models.CharField(blank=True, default='', max_length=40)),
                ('cursor', models.DateTimeField(null=True)),
                ('resume', models.JSONField(null=True)),
                ('checked', models.DateTimeField(null=True)),
                ('created', models.DateTimeField(default=django.utils.timezone.now)),
                ('client', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to='deceptionfield.client')),
            ],
            options={
                'constraints': [models.CheckConstraint(condition=models.Q(('type__in', ('aws', 'azure', 'gcp'))), name='cloudconnector_type'), models.CheckConstraint(condition=models.Q(('state__in', ('new', 'ok', 'failing', 'disabled'))), name='cloudconnector_state'), models.CheckConstraint(condition=models.Q(models.Q(('reason__in', ('Config invalid', 'Credentials unreadable', 'Destination address refused', 'Access refused', 'Provider unavailable', 'Request rejected', 'Provider answer malformed', 'Poll time spent')), ('state', 'failing')), models.Q(models.Q(('state', 'failing'), _negated=True), ('reason', '')), _connector='OR'), name='cloudconnector_reason_matches_state'), models.CheckConstraint(condition=models.Q(models.Q(('state', 'ok'), _negated=True), models.Q(('checked__isnull', False), ('cursor__isnull', False)), _connector='OR'), name='cloudconnector_ok_has_cursor')],
            },
        ),
    ]
