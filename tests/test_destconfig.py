"""Destination config: host profiles and console options per type, merged; secrets only from files."""
import pytest
from django.conf import settings

from deceptionfield import destconfig

PROFILES = {
    "elastic": {"url": "https://search.example.com", "index": "df", "key_file": "es.key"},
    "ndjson": {"path": "out.ndjson"},
    "webhook": {"url": "https://hooks.example.com/df", "secret_file": "hook.secret"},
    "slack": {"url_file": "slack.url"},
    "teams": {"url_file": "teams.url"},
    "email": {"host": "smtp.example.com", "port": 587, "user": "df", "password_file": "smtp.pass",
              "sender": "df@example.com"},
    "pagerduty": {"routing_key_file": "pd.key", "url": "https://events.pagerduty.com/v2/enqueue"},
    "opsgenie": {"key_file": "og.key", "url": "https://api.opsgenie.com"},
    "syslog": {"host": "siem.example.com", "port": 6514, "transport": "tls"},
    "splunk_hec": {"url": "https://splunk.example.com:8088/services/collector/event", "token_file": "hec.token"},
    "connectwise": {"url": "https://cw.example.com/v4_6_release/apis/3.0", "company_id": "acme",
                    "public_key": "pub", "client_id": "cid", "private_key_file": "cw.key"},
    "autotask": {"url": "https://webservices.autotask.net/atservicesrest/v1.0", "username": "api@example.com",
                 "integration_code": "code", "secret_file": "at.secret"},
    "halopsa": {"url": "https://halo.example.com", "auth_url": "https://halo.example.com/auth/token",
                "client_id": "cid", "client_secret_file": "halo.secret"},
    "sentinel": {"tenant_id": "11111111-2222-3333-4444-555555555555",
                 "client_id": "66666666-7777-8888-9999-aaaaaaaaaaaa", "client_secret_file": "sentinel.secret",
                 "dce_url": "https://df.westeurope-1.ingest.monitor.azure.com",
                 "dcr_id": "dcr-0123456789abcdef0123456789abcdef"},
}
OPTIONS = {  # The least each type needs.
    "email": {"to": ["soc@example.com"]},
    "connectwise": {"board_id": 1, "company": "acme", "close_status": "Closed", "reopen_status": "Reopened"},
    "autotask": {"queue_id": 1, "company_id": 2, "priority": 3, "close_status": 5, "reopen_status": 8},
    "halopsa": {"tickettype_id": 1, "client_id": 2, "close_status": 9, "reopen_status": 2},
}


def profile(type, **fields):
    return {"type": type, **PROFILES[type], **fields}


@pytest.mark.parametrize("type", sorted(PROFILES))
def test_every_type_validates(type):
    config = destconfig.merge(profile(type, sites=["hq"], clients=["north"]), OPTIONS.get(type, {}))
    assert config["type"] == type
    assert (config["allow_private"], config["allow_http"]) == (False, False)
    assert "sites" not in config and "clients" not in config  # Scope keys are the caller's, never config.
    for key, value in PROFILES[type].items():
        assert config[key] == value
    assert "options" not in PROFILES[type]
    for key, value in OPTIONS.get(type, {}).items():
        assert config["options"][key] == value
    allowed = destconfig.merge(profile(type, allow_private=True, allow_http=True), OPTIONS.get(type, {}))
    assert (allowed["allow_private"], allowed["allow_http"]) == (True, True)
    with pytest.raises(ValueError):  # Each profile field is required (or optional on purpose).
        destconfig.merge({"type": type}, OPTIONS.get(type, {}))
    with pytest.raises(ValueError):
        destconfig.merge(profile(type, surprise=1), OPTIONS.get(type, {}))
    filtered = destconfig.merge(profile(type), {**OPTIONS.get(type, {}),
                                                "filter": {"min_severity": "high", "events": ["opened"]}})
    assert filtered["options"]["filter"] == {"min_severity": "high", "events": ["opened"], "clients": []}


def test_type_defaults_and_bounds():
    for bad in ({"type": "carrier-pigeon"}, {"type": "email", **PROFILES["email"], "port": 0},
                {"type": "syslog", **PROFILES["syslog"], "transport": "sctp"},
                {"type": "webhook", **PROFILES["webhook"], "url": "ftp://hooks.example.com"}, "email", None):
        with pytest.raises(ValueError):
            destconfig.merge(bad, {})
    hec = destconfig.merge(profile("splunk_hec"), {})
    assert hec["options"] == {"sourcetype": "deceptionfield:ocsf"}
    assert destconfig.merge(profile("splunk_hec"), {"index": "df"})["options"]["index"] == "df"
    assert destconfig.merge(profile("syslog"), {}).get("ca_file") is None
    for type in ("connectwise", "autotask", "halopsa"):
        assert destconfig.merge(profile(type), OPTIONS[type])["options"]["close_on_resolve"] is True
        with pytest.raises(ValueError):
            destconfig.merge(profile(type), {})
    for to in ([], [f"soc{i}@example.com" for i in range(11)], ["not-an-address"], "soc@example.com"):
        with pytest.raises(ValueError):
            destconfig.merge(profile("email"), {"to": to})
    assert len(destconfig.merge(profile("email"), {"to": [f"s{i}@example.com" for i in range(10)]})["options"][
        "to"]) == 10
    # Halo's OAuth client and its customer are both `client_id`: one in the profile, one in the options.
    halo = destconfig.merge(profile("halopsa"), OPTIONS["halopsa"])
    assert (halo["client_id"], halo["options"]["client_id"]) == ("cid", 2)
    for bad_filter in ({"min_severity": "urgent"}, {"events": ["closed"]}, {"clients": "north"}, {"x": 1}, []):
        with pytest.raises(ValueError):
            destconfig.merge(profile("slack"), {"filter": bad_filter})


@pytest.mark.parametrize("options", [
    {"url": "https://evil.example.com"}, {"url_file": "/etc/passwd"}, {"secret_file": "x"}, {"host": "evil"},
    {"port": 25}, {"auth_url": "https://evil.example.com"}, {"password": "pw"}, {"routing_key": "k"},
    {"token": "t"}, {"api_key": "k"}, {"client_secret": "s"}, {"type": "webhook"}, {"allow_private": True},
    {"allow_http": True}, {"path": "/tmp/x"}, {"sender": "x@example.com"}, {"surprise": 1},
    {"filter": {"url": "https://evil.example.com"}}, {"to": ["soc@example.com"]},  # `to` is email's alone.
])
def test_options_cannot_carry_secrets_or_endpoints(options):
    with pytest.raises(ValueError) as refused:
        destconfig.merge(profile("slack"), options)
    assert "evil" not in str(refused.value) and "/etc/passwd" not in str(refused.value)  # Never echoes a value.
    if "to" not in options:
        with pytest.raises(ValueError):
            destconfig.merge(profile("email"), {**OPTIONS["email"], **options})


def test_errors_never_echo_profile_values():
    with pytest.raises(ValueError) as refused:
        destconfig.merge({"type": "webhook", "url": "https://hooks.example.com/T0/very-private", "secret_file": 7}, {})
    assert "very-private" not in str(refused.value) and "secret: " in str(refused.value)  # As the console labels it.


def test_secret_read_from_file_only(tmp_path):
    (settings.CONFIG_PATH.parent / "t4-hook.secret").write_text("  s3cret-value\n")
    config = destconfig.merge(profile("webhook", secret_file="t4-hook.secret"), {})
    assert destconfig.secret(config, "secret_file") == "s3cret-value"
    absolute = tmp_path / "abs.secret"
    absolute.write_text("other\n")
    assert destconfig.secret({"secret_file": str(absolute)}, "secret_file") == "other"
    with pytest.raises(ValueError):
        destconfig.secret(config, "url")  # Not a *_file field.
    (tmp_path / "empty.secret").write_text("\n")
    with pytest.raises(ValueError):
        destconfig.secret({"secret_file": str(tmp_path / "empty.secret")}, "secret_file")
    with pytest.raises(OSError):
        destconfig.secret({"secret_file": str(tmp_path / "missing")}, "secret_file")
