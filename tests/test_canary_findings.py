"""Canary hits raise canary-token-triggered findings, with the token and hit in the evidence and handoff packet."""
import json

import pytest
from django.conf import settings
from django.test import Client as HttpClient

from deceptionfield import canaries, canaryhttp, cli, intelligence, tenancy
from deceptionfield.models import CanaryHit, Delivery, Finding, Membership

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
LABEL = "Finance wiki: payroll page"
ZONE = "canary.test"
RULE = "canary-token-triggered"
SECRETS = ("COOKIESECRET", "QUERYSECRET", "AUTHSECRET")
SLACK = "Slackbot-LinkExpanding 1.1 (+https://api.slack.com/robots)"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


@pytest.fixture
def site(db, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "destinations", {"siem-one": {"type": "syslog"},
                                                         "siem-two": {"type": "syslog"}})
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return "a1"


@pytest.fixture(autouse=True)
def manual_recorder(monkeypatch):
    manual = canaryhttp.Recorder(threaded=False)
    monkeypatch.setattr(canaryhttp, "recorder", manual)
    return manual


@pytest.fixture
def analyst(django_user_model, site):
    user = django_user_model.objects.create_user("ana")
    Membership.objects.create(user=user, site_id=site, role="analyst")
    client = HttpClient()
    client.force_login(user)
    return client


def url_token():
    return canaries.create(SYSTEM, "a", "a1", "url", LABEL)


def follow(row, suffix="", user_agent=BROWSER, remote="203.0.113.9"):
    """A request for the token from a fresh client carrying a cookie, an Authorization header and a query value."""
    visitor = HttpClient()
    visitor.cookies["sessionid"] = "COOKIESECRET"
    response = visitor.get(f"/c/{row.ident}{suffix}?key=QUERYSECRET", REMOTE_ADDR=remote,
                           headers={"User-Agent": user_agent, "Authorization": "Bearer AUTHSECRET"})
    canaryhttp.recorder.drain()
    return response


def test_url_hit_raises_finding(site, django_user_model):
    row = url_token()
    assert follow(row).status_code == 200
    finding = Finding.objects.get()
    assert (finding.rule, finding.title) == (RULE, f"Canary token triggered ({LABEL})")
    assert finding.reason == ("Someone followed or resolved a canary token planted outside the decoy fleet. "
                              "The token's label says where it was planted.")
    assert finding.evidence == CanaryHit.objects.get(token=row).observation
    assert sorted(Delivery.objects.filter(evidence=finding.evidence).values_list("destination", flat=True)) == [
        "siem-one", "siem-two"]
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    api = HttpClient()
    api.force_login(boss)
    items = api.get("/api/v1/findings", {"client": "a", "site": "a1"}).json()["items"]
    assert [(item["id"], item["rule"], item["client"], item["site"]) for item in items] == [
        (finding.pk, RULE, "a", "a1")]


def test_dns_hit_raises_finding(site, manual_recorder, settings):
    settings.CANARY_DNS_ZONE = ZONE
    row = canaries.create(SYSTEM, "a", "a1", "dns", "Printer config share")
    cli.queue_canary_hit(row.ident, "dns", "192.0.2.10", {"qname": f"x.{row.ident}.{ZONE}", "qtype": "A",
                                                          "labels": ["x"]})
    manual_recorder.drain()
    finding = Finding.objects.get()
    assert finding.rule == RULE and finding.evidence.listener == "canary-dns"
    assert finding.evidence.sensor.site_id == "a1"


def test_folded_hits_raise_one_finding(site):
    row = url_token()
    for _ in range(3):
        follow(row)
    hit = CanaryHit.objects.get()
    row.refresh_from_db()
    assert Finding.objects.count() == 1 and hit.folded == 2 and row.hits == 3


def test_evidence_page_shows_token_and_hit(site, analyst):
    row = url_token()
    follow(row, "/Q3/report.pdf")
    follow(row, "/Q3/report.pdf")
    obs = Finding.objects.get().evidence
    response = analyst.get(f"/api/v1/operations/observations/{obs.pk}")
    page, body = response.json(), response.content.decode()
    assert page["canary"]["label"] == LABEL and page["canary"]["kind"] == "URL token"
    rows = dict(map(tuple, page["canary"]["rows"]))
    assert rows["Path"] == "/Q3/report.pdf" and page["canary"]["folded"] == 1
    assert rows["Query names"] == "key"  # The parameter name is evidence; its value is not.
    assert page["canary"]["preview"] is None
    # The synthetic sensor has no placement or exception worth showing.
    assert page["placement"] is None and page["exception"] is None
    for secret in (*SECRETS, "Bearer"):
        assert secret not in body


def test_attribution_dns_names_resolver(site, settings):
    settings.CANARY_DNS_ZONE = ZONE
    row = canaries.create(SYSTEM, "a", "a1", "dns", "Printer config share")
    hit = canaries.record(row.ident, "dns", "192.0.2.10", {"qname": f"{row.ident}.{ZONE}", "qtype": "A",
                                                            "labels": []})
    text = intelligence.attribution(hit.observation)
    assert "192.0.2.10" in text and "resolver" in text and "not the attacker" in text


def test_attribution_url_may_be_proxy(site):
    row = url_token()
    follow(row)
    text = intelligence.attribution(CanaryHit.objects.get().observation)
    assert "203.0.113.9" in text and "socket peer" in text and "proxy" in text
    assert "link preview" not in text


def test_link_preview_labelled_not_suppressed(site, analyst):
    row = url_token()
    follow(row, user_agent=SLACK, remote="198.51.100.20")
    hit = CanaryHit.objects.get()
    assert hit.preview == "Slack" and Finding.objects.get().rule == RULE
    obs = hit.observation
    text = intelligence.attribution(obs)
    assert "The user agent names Slack's link-preview fetcher" in text and "198.51.100.20" in text
    assert "can be forged" in text
    assert analyst.get(f"/api/v1/operations/observations/{obs.pk}").json()["canary"]["preview"] == "Slack"
    assert canaries.evidence(obs)["preview"] == "Slack"


def test_preview_table():
    assert len(canaries.LINK_PREVIEWS) == 11
    for pattern, service in canaries.LINK_PREVIEWS:
        assert canaries.preview_service(f"Mozilla/5.0 (compatible; {pattern.upper()}/2.0)") == service
    expected = {"Slackbot-LinkExpanding": "Slack", "Slack-ImgProxy": "Slack", "SkypeUriPreview": "Microsoft Teams",
                "MicrosoftPreview": "Microsoft Outlook or Teams", "Discordbot": "Discord", "TelegramBot": "Telegram",
                "WhatsApp/": "WhatsApp", "facebookexternalhit": "Facebook", "Twitterbot": "X",
                "LinkedInBot": "LinkedIn", "Mattermost-Bot": "Mattermost"}
    assert dict(canaries.LINK_PREVIEWS) == expected
    assert canaries.preview_service(BROWSER) is None
    assert canaries.preview_service("WhatsApp/2.23.20.0 A") == "WhatsApp"
    assert canaries.preview_service(BROWSER + " WhatsApp") is None  # Only the fetcher's own token.
    assert canaries.preview_service("") is None and canaries.preview_service(None) is None


def test_handoff_carries_canary_block(site):
    row = url_token()
    follow(row, "/Q3/report.pdf")
    follow(row, "/Q3/report.pdf")
    finding = Finding.objects.get()
    packet = intelligence.handoff(finding)
    block = packet["canary"]
    assert {key: block[key] for key in ("label", "kind", "site", "folded", "preview")} == {
        "label": LABEL, "kind": "url", "site": "a1", "folded": 1, "preview": None}
    assert block["detail"]["path"] == "/Q3/report.pdf" and block["detail"]["query_names"] == ["key"]
    assert packet["rule"]["id"] == RULE and "socket peer" in packet["attribution"]
    text = json.dumps(packet, default=str)
    for secret in (*SECRETS, "Bearer"):
        assert secret not in text
