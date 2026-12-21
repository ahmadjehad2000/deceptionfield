"""Secrets and paths in sections saved from the console (config.save_section): a host file can be named only in
manager.toml (OPS-069), and typing a destination profile's secret again keeps every saved destination working
(OPS-082)."""
import importlib

import pytest
from django.apps import apps as django_apps
from django.test import Client as HttpClient

from deceptionfield import config, destconfig
from deceptionfield.models import DestinationRevision, Setting

pytestmark = pytest.mark.django_db
API = "/api/v1"


def boss(tenants):
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    return http


def put_section(http, name, value):
    return http.put(f"{API}/settings/sections/{name}", {"value": value}, content_type="application/json")


@pytest.mark.parametrize("name,value", [
    ("destination_profiles", {"x": {"type": "splunk_hec", "url": "https://splunk.example.test/services/collector/event",
                                    "token_file": "/etc/hostname"}}),
    ("destination_profiles", {"x": {"type": "webhook", "url": "https://hooks.example.test/x",
                                    "secret_file": "manager.key"}}),  # Relative: the manager's own key.
    ("ai", {"evil": {"type": "openai", "model": "m", "url": "https://ai.example.test/", "key_file": "/etc/shadow"}}),
    ("destination_profiles", {"x": {"type": "ndjson", "path": "/var/lib/postgresql/data/pg_hba.conf"}}),
    ("destination_profiles", {"x": {"type": "ndjson", "path": "exports/../manager.key"}}),
])
def test_a_host_path_is_refused_from_the_console(tenants, name, value):
    answer = put_section(boss(tenants), f"{name}", value)
    assert answer.status_code == 422, answer.content
    assert "manager.toml" in answer.json()["detail"] or "exports/" in answer.json()["detail"]
    assert not Setting.objects.filter(key=f"section:{name}").exists()


def test_an_archive_under_exports_is_allowed(tenants):
    answer = put_section(boss(tenants), "destination_profiles", {"a": {"type": "ndjson", "path": "exports/n.ndjson"}})
    assert answer.status_code == 200, answer.content


def test_a_path_stored_by_rc1_is_never_read_or_written(tenants):
    Setting.objects.create(key="section:destination_profiles", value={
        "x": {"type": "splunk_hec", "url": "https://s.example.test/", "token_file": "/etc/hostname"},
        "n": {"type": "ndjson", "path": "/etc/cron.d/x"}})
    config.forget()
    profiles = config.section("destination_profiles")
    with pytest.raises(destconfig.NotUsable):
        destconfig.secret(profiles["x"], "token_file")
    with pytest.raises(destconfig.NotUsable):
        destconfig.archive_path(profiles["n"])


def test_typing_a_profile_secret_again_keeps_its_destinations_working(tenants):
    http = boss(tenants)
    profile = {"type": "slack", "url_file": {"secret": "https://hooks.slack.test/one"}}
    assert put_section(http, "destination_profiles", {"chat": profile}).status_code == 200
    saved = http.post(f"{API}/destinations", {"scope": "org", "client": None, "name": "chat", "profile": "chat",
                                              "options": {}, "enabled": True, "previous": 0},
                      content_type="application/json")
    assert saved.status_code == 201, saved.content
    revision = DestinationRevision.objects.get(name="chat")
    assert destconfig.secret(revision.config, "url_file") == "https://hooks.slack.test/one"
    # The same profile saved again with the secret typed in (a rotation): the destination follows it.
    assert put_section(http, "destination_profiles", {"chat": {
        "type": "slack", "url_file": {"secret": "https://hooks.slack.test/two"}}}).status_code == 200
    revision.refresh_from_db()
    config.forget()
    assert destconfig.secret(revision.config, "url_file") == "https://hooks.slack.test/two"
    assert Setting.objects.filter(key__startswith="secret:destination_profiles.").count() == 1


def test_a_secret_a_destination_still_names_is_kept(tenants):
    http = boss(tenants)
    assert put_section(http, "destination_profiles", {"chat": {
        "type": "slack", "url_file": {"secret": "https://hooks.slack.test/one"}}}).status_code == 200
    http.post(f"{API}/destinations", {"scope": "org", "client": None, "name": "chat", "profile": "chat",
                                      "options": {}, "enabled": True, "previous": 0}, content_type="application/json")
    # The profile is removed; the destination saved with it still names its secret, which stays.
    assert put_section(http, "destination_profiles", {}).status_code == 200
    revision = DestinationRevision.objects.get(name="chat")
    config.forget()
    assert destconfig.secret(revision.config, "url_file") == "https://hooks.slack.test/one"


def test_a_missing_secret_is_a_clear_delivery_reason():
    with pytest.raises(destconfig.NotUsable, match="save the destination again"):
        destconfig.secret({"url_file": "db:destination_profiles.chat.url_file.gone"}, "url_file")


def test_the_migration_repairs_destinations_rc1_broke(tenants):
    http = boss(tenants)
    assert put_section(http, "destination_profiles", {"chat": {
        "type": "slack", "url_file": {"secret": "https://hooks.slack.test/one"}}}).status_code == 200
    http.post(f"{API}/destinations", {"scope": "org", "client": None, "name": "chat", "profile": "chat",
                                      "options": {}, "enabled": True, "previous": 0}, content_type="application/json")
    revision = DestinationRevision.objects.get(name="chat")
    DestinationRevision.objects.filter(pk=revision.pk).update(  # As 0.2.4rc1 left it: a ref to a deleted secret.
        config={**revision.config, "url_file": "db:destination_profiles.chat.url_file.deleted0"})
    module = importlib.import_module("deceptionfield.migrations.0054_repair_destination_secrets")
    module.repair(django_apps, None)
    revision.refresh_from_db()
    config.forget()
    assert destconfig.secret(revision.config, "url_file") == "https://hooks.slack.test/one"
