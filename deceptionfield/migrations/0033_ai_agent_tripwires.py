"""Phase 4D: AI-agent tripwires as token kinds (a decoy MCP server, a honey LLM key, a canary document, a decoy
agent card), each with its own lure shape and no match. The lure constraint also pins the JSON type of the
fields the listener's routes read: a signing or bait `key` is a string, `tools` an array.

Unreleased: later 4D steps add their operations to this migration rather than a new one.
The kinds and forms below are frozen copies of `tripwires.KINDS` and `tripwires.AI_DOC_FORMS` as of this
migration; do not import that module.
"""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('rusefield', '0032_cloud_and_identity'),
    ]

    operations = [
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_kind',
        ),
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_response_per_kind',
        ),
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_match_per_kind',
        ),
        migrations.RemoveConstraint(
            model_name='canarytoken',
            name='canarytoken_lure_per_kind',
        ),
        migrations.AlterField(
            model_name='canarytoken',
            name='kind',
            field=models.CharField(choices=[('url', 'url'), ('dns', 'dns'), ('aws_key', 'aws_key'), ('azure_app', 'azure_app'), ('gcp_key', 'gcp_key'), ('entra_user', 'entra_user'), ('ad_user', 'ad_user'), ('mcp_server', 'mcp_server'), ('llm_key', 'llm_key'), ('ai_doc', 'ai_doc'), ('agent_card', 'agent_card')], max_length=10),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(('kind__in', ('url', 'dns', 'aws_key', 'azure_app', 'gcp_key', 'entra_user', 'ad_user', 'mcp_server', 'llm_key', 'ai_doc', 'agent_card'))), name='canarytoken_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind', 'url'), ('response__in', ('gif', 'notfound'))), models.Q(('kind__in', ('dns', 'aws_key', 'azure_app', 'gcp_key', 'entra_user', 'ad_user', 'mcp_server', 'llm_key', 'ai_doc', 'agent_card')), ('response', '')), _connector='OR'), name='canarytoken_response_per_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind__in', ('url', 'dns', 'mcp_server', 'llm_key', 'ai_doc', 'agent_card')), ('match', '')), models.Q(('kind', 'aws_key'), ('match__regex', '^AKIA[A-Z0-9]{12,60}$')), models.Q(('kind', 'azure_app'), ('match__regex', '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')), models.Q(('kind', 'gcp_key'), ('match__regex', '^[a-z0-9-]{1,64}@[a-z0-9.-]{1,120}\\.gserviceaccount\\.com$')), models.Q(('kind', 'entra_user'), ('match__regex', '^[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,120}$')), models.Q(('kind', 'ad_user'), ('match__regex', '^[a-z0-9][a-z0-9.-]{0,62}\\\\[a-z0-9._$-]{1,20}$')), _connector='OR'), name='canarytoken_match_per_kind'),
        ),
        migrations.AddConstraint(
            model_name='canarytoken',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('kind__in', ('url', 'dns')), ('lure', {})), models.Q(('kind', 'aws_key'), ('lure__has_key', 'secret_access_key')), models.Q(('kind', 'ad_user'), ('lure__has_key', 'key'), models.lookups.Exact(models.Func(models.F('lure__key'), function='jsonb_typeof', output_field=models.CharField()), 'string')), ('kind__in', ('azure_app', 'gcp_key', 'entra_user')), models.Q(('kind', 'mcp_server'), ('lure__has_key', 'tools'), models.lookups.Exact(models.Func(models.F('lure__tools'), function='jsonb_typeof', output_field=models.CharField()), 'array')), models.Q(('kind', 'llm_key'), ('lure__has_key', 'key'), models.lookups.Exact(models.Func(models.F('lure__key'), function='jsonb_typeof', output_field=models.CharField()), 'string')), models.Q(('kind', 'ai_doc'), ('lure__form__in', ('runbook', 'skill', 'hidden')), ('lure__has_key', 'form')), models.Q(('kind', 'agent_card'), ('lure', {})), _connector='OR'), name='canarytoken_lure_per_kind'),
        ),
    ]
