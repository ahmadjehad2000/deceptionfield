"""Operations that change something leave one audit row, and those that change nothing leave none (OPS-015,
OPS-134, OPS-043, OPS-066, OPS-140)."""
import pytest
from django.test import Client as HttpClient

from deceptionfield import config, tenancy
from deceptionfield.maintenance import retain
from deceptionfield.models import AuditEvent, Setting, Site
from test_tenancy_admin import run_cli

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")


def actions(name):
    return list(AuditEvent.objects.filter(action=name).values_list("detail", flat=True))


def test_a_site_quota_from_the_cli_is_audited(monkeypatch, df_config, site_with_sensor):
    run_cli(monkeypatch, df_config, "quota", "north", "5000")
    assert Site.objects.get(pk="north").quota == 5000
    [detail] = actions("site.quota")
    assert detail["to"] == 5000
    run_cli(monkeypatch, df_config, "quota", "north", "5000")  # The same quota again: nothing changed.
    assert len(actions("site.quota")) == 1
    assert AuditEvent.objects.get(action="site.quota").actor.startswith("cli:")


def test_a_retention_purge_is_audited_with_its_cutoff_and_counts(site_with_sensor):
    retain("north", 30, execute=False)
    assert actions("retention.purge") == []  # A dry run changes nothing.
    retain("north", 30, execute=True, actor="cli:ops")
    [event] = AuditEvent.objects.filter(action="retention.purge")
    assert event.actor == "cli:ops" and event.target_id == "north"
    assert set(event.detail) == {"ingested_before", "observations", "incidents_removed"}


def test_a_grant_mode_or_quota_that_changes_nothing_is_not_audited(django_user_model, site_with_sensor):
    person = django_user_model.objects.create_user("pat")
    tenancy.grant(SYSTEM, person, site="north", site_role="viewer")
    tenancy.grant(SYSTEM, person, site="north", site_role="viewer")
    assert len(actions("grant")) == 1
    tenancy.grant(SYSTEM, person, site="north", site_role="analyst")
    assert len(actions("grant")) == 2
    mode = tenancy._organization().mode
    tenancy.set_mode(SYSTEM, mode)
    assert actions("org.mode") == []
    quota = tenancy.set_client_quota(SYSTEM, "default", 7).quota
    tenancy.set_client_quota(SYSTEM, "default", quota)
    assert len(actions("client.quota")) == 1


def test_a_reset_that_drops_nothing_is_not_audited_and_a_deployment_key_is_refused(monkeypatch, settings):
    config.reset("boss", "research.retention_days")
    assert actions("setting.reset") == []
    config.save("boss", "research.retention_days", 9)
    config.reset("boss", "research.retention_days")
    assert len(actions("setting.reset")) == 1
    with pytest.raises(ValueError, match="deployment"):
        config.reset("boss", "capture.pcap_dir")


def test_a_pin_shows_the_console_value_it_hides_until_dropped(monkeypatch, settings, django_user_model):
    config.save("boss", "research.retention_days", 60)
    monkeypatch.setitem(settings.CONFIG, "research", {"retention_days": 14})
    settings.RESEARCH_RETENTION_DAYS = 14  # As the manager reads manager.toml at start.
    config.forget()
    described = config.describe("research.retention_days")
    assert described["value"] == 14 and described["source"] == "host" and described["shadowed"] == {"value": 60}
    config.reset("boss", "research.retention_days")  # Dropping the hidden value is allowed, and audited.
    assert config.describe("research.retention_days")["shadowed"] is None
    assert not Setting.objects.filter(key="research.retention_days").exists()


def test_the_api_answers_422_for_resetting_a_deployment_key(django_user_model):
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    http = HttpClient()
    http.force_login(boss)
    response = http.delete("/api/v1/settings/keys/capture.pcap_dir")
    assert response.status_code == 422 and "deployment" in response.json()["detail"]
