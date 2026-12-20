"""Install settings in the console (config.py, api/settings.py): who may see and change them, the host pinning a
value, secrets kept encrypted and write-only, sections validated as manager.toml is, and every runtime read going
through the registry."""
import pathlib
import re

import pytest
from django.test import Client as HttpClient

from deceptionfield import config, destconfig
from deceptionfield.models import AuditEvent, Setting

pytestmark = pytest.mark.django_db
API = "/api/v1"


def as_user(tenants, name):
    http = HttpClient()
    http.force_login(tenants.users[name])
    return http


def put(http, path, body):
    return http.put(API + path, body, content_type="application/json")


def test_only_an_mssp_admin_sees_or_changes_settings(tenants):
    for name in ("analyst", "admin_a", "viewer_a"):
        http = as_user(tenants, name)
        assert http.get(f"{API}/settings").status_code == 404
        assert put(http, "/settings/keys/fetch.enabled", {"value": True}).status_code == 404
    got = as_user(tenants, "boss").get(f"{API}/settings").json()
    keys = {k["key"]: k for k in got["keys"]}
    assert keys["research.retention_days"]["value"] == 30 and keys["research.retention_days"]["source"] == "default"
    assert not keys["capture.pcap_dir"]["editable"]
    assert {s["name"] for s in got["sections"]} >= {"ai", "cloud", "organization", "destination_profiles"}


def test_a_key_is_validated_saved_audited_and_reset(tenants, settings):
    boss = as_user(tenants, "boss")
    bad = put(boss, "/settings/keys/research.retention_days", {"value": 0})
    assert bad.status_code == 422 and "1 to 3650" in bad.json()["detail"]
    assert put(boss, "/settings/keys/fetch.egress", {"value": "direct"}).status_code == 422  # Not allowed yet.
    assert put(boss, "/settings/keys/research.retention_days", {"value": 7}).json()["source"] == "console"
    assert config.value("research.retention_days") == 7
    assert AuditEvent.objects.filter(action="setting.change", target_id="research.retention_days").exists()
    assert boss.delete(f"{API}/settings/keys/research.retention_days").json()["value"] == 30
    assert config.value("research.retention_days") == settings.RESEARCH_RETENTION_DAYS


def test_the_host_pins_a_key(tenants, monkeypatch, settings):
    monkeypatch.setitem(settings.CONFIG, "research", {"retention_days": 9})
    settings.RESEARCH_RETENTION_DAYS = 9
    boss = as_user(tenants, "boss")
    described = next(k for k in boss.get(f"{API}/settings").json()["keys"] if k["key"] == "research.retention_days")
    assert (described["source"], described["editable"], described["value"]) == ("host", False, 9)
    refused = put(boss, "/settings/keys/research.retention_days", {"value": 7})
    assert refused.status_code == 422 and "manager.toml" in refused.json()["detail"]


def test_a_secret_is_encrypted_write_only_and_read_by_the_fetcher(tenants):
    boss = as_user(tenants, "boss")
    answer = put(boss, "/settings/keys/fetch.urlhaus_key", {"value": "uh-secret-123"}).json()
    assert answer["value"] == {"set": True}
    row = Setting.objects.get(key="fetch.urlhaus_key")
    assert "uh-secret-123" not in row.secret_enc and row.value is None
    from deceptionfield import fetcher
    assert fetcher._key("fetch.urlhaus_key") == "uh-secret-123"
    event = AuditEvent.objects.get(target_id="fetch.urlhaus_key")
    assert "uh-secret-123" not in str(event.detail)


def test_a_section_takes_secrets_validates_and_is_read_by_its_consumer(tenants):
    boss = as_user(tenants, "boss")
    profile = {"local": {"type": "ollama", "url": "http://10.0.0.5:11434", "model": "llama3", "allow_private": True,
                         "allow_http": True, "key_file": {"secret": "ollama-key"}}}
    stored = put(boss, "/settings/sections/ai", {"value": profile}).json()["value"]
    ref = stored["local"]["key_file"]
    assert ref.startswith("db:") and "ollama-key" not in str(stored)
    assert destconfig.secret(stored["local"], "key_file") == "ollama-key"
    from deceptionfield.ai import config as ai_config
    assert [p["name"] for p in ai_config.listing()] == ["local"]
    # Saving again with the reference keeps the secret; a typed field that fails validation is refused.
    assert put(boss, "/settings/sections/ai", {"value": {"local": {**profile["local"], "key_file": ref}}}).status_code == 200
    bad = put(boss, "/settings/sections/ai", {"value": {"x": {"type": "ollama", "model": "m"}}})
    assert bad.status_code == 422 and "url" in bad.json()["detail"]
    # Removing the provider removes its secret.
    put(boss, "/settings/sections/ai", {"value": {}})
    assert not Setting.objects.filter(key__startswith="secret:ai.").exists()


def test_sso_and_peer_lists_from_the_console(tenants):
    boss = as_user(tenants, "boss")
    sso = {"issuer": "https://id.example", "client_id": "df", "secret_file": {"secret": "s3"},
           "redirect_uri": "https://df.example/organization/callback/", "subjects": {"abc": "boss"}}
    assert put(boss, "/settings/sections/organization", {"value": sso}).status_code == 200
    assert config.section("organization")["client_id"] == "df"
    assert put(boss, "/settings/sections/peer_lists", {"value": {"a1": ["10.0.0.9", "nope"]}}).status_code == 422
    put(boss, "/settings/sections/peer_lists", {"value": {"a1": ["10.0.0.9"]}})
    from deceptionfield import services
    assert services.peer_list("a1") == ("enabled", {"10.0.0.9"})


def test_console_hosts_are_allowed_and_cookies_follow_settings(tenants, settings):
    boss = as_user(tenants, "boss")
    put(boss, "/settings/keys/hosts", {"value": ["df.example.net"]})
    assert "df.example.net" in list(settings.ALLOWED_HOSTS) or "df.example.net" in list(
        config.AllowedHosts(["127.0.0.1"]))
    put(boss, "/settings/keys/secure_cookies", {"value": True})
    answer = HttpClient().get("/login/")
    assert all(morsel["secure"] for morsel in answer.cookies.values())


def test_runtime_reads_go_through_the_registry():
    """No module reads the host config directly: a value set in the console must reach every reader."""
    root = pathlib.Path(__file__).resolve().parents[2] / "deceptionfield"
    allowed = {"settings.py", "config.py"}
    offenders = []
    for path in root.rglob("*.py"):
        if str(path.relative_to(root)) in allowed or "migrations" in path.parts:
            continue
        text = path.read_text("utf-8")
        if re.search(r"settings\.CONFIG(\.get|\[)", text):
            offenders.append(str(path.relative_to(root)))
    assert offenders == []
