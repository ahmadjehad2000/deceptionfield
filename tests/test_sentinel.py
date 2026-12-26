"""Microsoft Sentinel: notices and records into a Log Analytics custom table through the Logs Ingestion API,
against a fake identity platform and data collection endpoint (tests/fakes.py FakeSentinel)."""
import json

import pytest

from deceptionfield import destconfig, export, services
from deceptionfield.channels import sentinel
from deceptionfield.models import Delivery

from fakes import FakeSentinel
from test_channels import LOCAL, destination, ingest, manifest, probe, rows, secret

pytestmark = pytest.mark.django_db
TENANT, APP = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-aaaaaaaaaaaa"
DCR = "dcr-" + "0123456789abcdef" * 2


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest()))


@pytest.fixture(autouse=True)
def fresh_tokens():
    sentinel._tokens.clear()
    yield
    sentinel._tokens.clear()


@pytest.fixture
def azure():
    with FakeSentinel(TENANT, APP, "app-secret-1", DCR) as fake:
        yield fake


def profile(fake, tmp_path, secret_text="app-secret-1", **extra):
    return {"type": "sentinel", "tenant_id": TENANT, "client_id": APP,
            "client_secret_file": secret(tmp_path, "sentinel.secret", secret_text), "dce_url": fake.url,
            "login_url": fake.url, "dcr_id": DCR, **LOCAL, **extra}


def test_profile_is_checked():
    good = {"type": "sentinel", "tenant_id": TENANT, "client_id": APP, "client_secret_file": "s",
            "dce_url": "https://df.westeurope-1.ingest.monitor.azure.com", "dcr_id": DCR}
    config = destconfig.merge(good, {})
    assert config["stream"] == "Custom-DeceptionfieldEvents" and config["login_url"].startswith("https://login.")
    for field, value in (("tenant_id", "contoso"), ("dcr_id", "dcr-XYZ"), ("stream", "DeceptionfieldEvents"),
                         ("stream", "Custom-a;b")):
        with pytest.raises(ValueError):
            destconfig.merge({**good, field: value}, {})
    with pytest.raises(ValueError, match="dce_url"):  # Console options never move the endpoint.
        destconfig.merge(good, {"dce_url": "https://elsewhere.example"})


def test_notices_and_records_become_rows(hq, azure, tmp_path):
    destination("sentinel", profile(azure, tmp_path))
    destination("sentinel-records", profile(azure, tmp_path), scope="site")
    ingest(hq, peer="198.51.100.1")
    ingest(hq, peer="198.51.100.2")
    export.work()
    assert rows("sentinel") == rows("sentinel-records") == [("acknowledged", "")] * 2
    assert len(azure.tokens) == 1  # One sign-in, kept for both destinations' calls.
    notices = [row for row in azure.rows if row["Kind"] == "notice"]
    records = [row for row in azure.rows if row["Kind"] == "record"]
    assert len(notices) == len(records) == 2
    for row in notices:
        assert row["Event"] == "opened" and row["Severity"] in ("low", "medium", "high", "critical")
        assert row["Source"].startswith("198.51.100.") and row["Ocsf"]["finding_info"]["uid"] == row["Incident"]
        assert row["TimeGenerated"] and row["Reference"].startswith("INC-")
    for row in records:
        assert row["Event"] == "GET served" and row["Source"].startswith("198.51.100.")
    assert {row["EventId"] for row in notices} == {f"sentinel-{d.pk}" for d in
                                                    Delivery.objects.filter(destination="sentinel")}


def test_refused_sign_in_and_bad_answers(hq, azure, tmp_path):
    destination("sentinel", profile(azure, tmp_path, secret_text="wrong"))
    ingest(hq)
    export.work()
    assert rows("sentinel") == [sentinel.DENIED] and azure.refused == 1 and not azure.posts
    Delivery.objects.all().delete()
    destination("sentinel", profile(azure, tmp_path))
    azure.answer = (403, {"error": {"code": "OperationFailed"}})  # The app lacks the Monitoring Metrics Publisher role.
    ingest(hq, peer="198.51.100.7")
    export.work()
    assert rows("sentinel") == [("rejected", "HTTP 403")]


def test_a_sign_in_service_in_trouble_is_asked_again(hq, azure, tmp_path, monkeypatch):
    import httpx

    from deceptionfield.channels import sentinel
    destination("sentinel", profile(azure, tmp_path))
    ingest(hq)
    post = httpx.Client.post

    def down(self, url, **kwargs):
        return httpx.Response(503, headers={"Retry-After": "7"}, request=httpx.Request("POST", url)) if "/oauth2/" in str(url) \
            else post(self, url, **kwargs)
    monkeypatch.setattr(httpx.Client, "post", down)
    export.work()
    (state, reason), = rows("sentinel")
    assert state == "delayed" and "503" in reason and reason != sentinel.DENIED[1]


def test_a_stale_token_is_dropped_and_rows_split_under_a_megabyte(azure, tmp_path):
    config = destconfig.merge(profile(azure, tmp_path), {})
    notice = {"incident": {"uid": "u", "ref": "INC-1", "source": "198.51.100.3", "url": ""}, "event": "opened",
              "id": "n-1", "snapshot": {"severity": "high", "last_seen": "2026-12-01T12:00:00+00:00"},
              "ocsf": {"finding_info": {"uid": "u", "title": "x" * 300_000}}}
    bodies = [{**notice, "id": f"n-{i}"} for i in range(5)]
    assert sentinel.send(config, bodies) == [("acknowledged", "")] * 5
    assert len(azure.posts) >= 2 and all(len(post.body) <= sentinel.REQUEST_MAX for post in azure.posts)
    assert [row["EventId"] for row in azure.rows] == [f"n-{i}" for i in range(5)]
    sentinel._tokens[next(iter(sentinel._tokens))] = ("revoked", 1e12)  # Azure revoked it before it expired.
    assert sentinel.send(config, bodies[:1]) == [("rejected", "HTTP 401")]
    assert sentinel.send(config, bodies[:1]) == [("acknowledged", "")] and len(azure.tokens) == 2


def test_unreachable_and_probe(db, azure, tmp_path):
    down = destconfig.merge({**profile(azure, tmp_path), "login_url": "http://127.0.0.1:9"}, {})
    assert sentinel.send(down, [{"incident": {}, "id": "x"}]) == [("delayed", "Destination unavailable")]
    assert probe(destination("probe-sentinel", profile(azure, tmp_path))) == "Test delivered"
    assert json.loads(azure.posts[-1].body)[0]["Kind"] == "notice"


def test_no_secret_reaches_the_rows(hq, azure, tmp_path):
    destination("sentinel", profile(azure, tmp_path))
    ingest(hq)
    export.work()
    assert all("app-secret-1" not in post.body.decode() for post in azure.posts)
    assert "app-secret-1" not in str(list(Delivery.objects.values_list("reason", flat=True)))
