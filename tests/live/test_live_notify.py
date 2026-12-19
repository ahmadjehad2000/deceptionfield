"""Chat, paging and Splunk destinations against a real account. Each test sends one notice marked as a test
(`Deceptionfield test notice`, `test: true`) through the destination's own sender and, where the vendor's API
allows it, takes it away again. Skipped unless the account's variables are set: README.md lists them."""
import time

import httpx
import pytest

from conftest import account, quiet, sample_notice

DELIVERED = [("acknowledged", "")]


def deliver(profile: dict, *bodies: dict) -> list:
    from deceptionfield import channels, destconfig

    return channels._deliver(destconfig.merge(profile, {}), list(bodies))


def test_slack_incoming_webhook_takes_the_message(secret):
    """Slack answers 200 `ok` only when the message is posted. An incoming webhook cannot delete its message:
    remove `Deceptionfield test notice` from the channel by hand."""
    env = account("SLACK", "WEBHOOK")
    assert deliver({"type": "slack", "url_file": secret("slack.url", env["webhook"])}, sample_notice()) == DELIVERED


def test_teams_workflow_webhook_takes_the_card(secret):
    """The Workflows trigger answers 202 when the flow run is queued, which is what `acknowledged` means here:
    look in the channel for the card, and at the flow's run history if it is not there."""
    env = account("TEAMS", "WEBHOOK")
    assert deliver({"type": "teams", "url_file": secret("teams.url", env["webhook"])}, sample_notice()) == DELIVERED


def test_pagerduty_opens_one_alert_and_resolves_it(secret):
    """A trigger and a resolve with the incident's `dedup_key`: one alert, opened and closed."""
    env = account("PAGERDUTY", "KEY", optional=("URL",))
    profile = {"type": "pagerduty", "routing_key_file": secret("pd.key", env["key"]),
               "url": env["url"] or "https://events.pagerduty.com/v2/enqueue"}
    opened = sample_notice("opened")
    resolved = sample_notice("resolved")
    resolved["incident"]["uid"] = opened["incident"]["uid"]
    try:
        assert deliver(profile, opened) == DELIVERED
        assert deliver(profile, opened) == DELIVERED  # A redelivery: the same key, so no second alert.
    finally:
        assert deliver(profile, resolved) == DELIVERED


def test_opsgenie_opens_one_alert_and_closes_it(secret):
    """Create, then close by alias. With `DF_LIVE_OPSGENIE_URL` the same requests go to Jira Service
    Management's integration endpoint or to Opsgenie's EU instance."""
    env = account("OPSGENIE", "KEY", optional=("URL",))
    base = (env["url"] or "https://api.opsgenie.com").rstrip("/")
    profile = {"type": "opsgenie", "key_file": secret("og.key", env["key"]), "url": base}
    opened = sample_notice("opened")
    resolved = sample_notice("resolved")
    resolved["incident"]["uid"] = opened["incident"]["uid"]
    alias = f"df-{opened['incident']['uid']}"
    headers = {"Authorization": "GenieKey " + env["key"]}
    try:
        assert deliver(profile, opened) == DELIVERED
        deadline = time.monotonic() + 60  # Opsgenie makes the alert after it answers 202.
        while True:
            found = quiet(lambda: httpx.get(f"{base}/v2/alerts/{alias}", params={"identifierType": "alias"},
                                            headers=headers, timeout=15))
            if found.status_code == 200 or time.monotonic() > deadline:
                break
            time.sleep(3)
        if found.status_code in (401, 403):
            pytest.skip("the key can create and close alerts but not read them: alert not read back")
        assert found.status_code == 200
        alert = found.json()["data"]
        assert alert["alias"] == alias and alert["message"].endswith("Deceptionfield test notice (opened)")
        assert alert["status"] == "open" and alert["priority"] == "P4"
    finally:
        assert deliver(profile, resolved) == DELIVERED


def test_splunk_hec_takes_the_notice_and_the_search_finds_it(secret):
    """One event into the account's HTTP Event Collector. With `DF_LIVE_SPLUNK_API_URL` (the management port)
    and `DF_LIVE_SPLUNK_API_TOKEN` (an authentication token that may search) it is then found by its id.
    Splunk keeps what it indexes: the event stays until the index ages it out."""
    env = account("SPLUNK", "URL", "TOKEN", optional=("CA_FILE", "INDEX", "API_URL", "API_TOKEN", "ALLOW_PRIVATE"))
    profile = {"type": "splunk_hec", "url": env["url"], "token_file": secret("hec.token", env["token"])}
    if env["ca_file"]:
        profile["ca_file"] = env["ca_file"]
    if env["allow_private"] == "1":
        profile["allow_private"] = True
    from deceptionfield import channels, destconfig

    options = {"index": env["index"]} if env["index"] else {}
    body = sample_notice()
    assert channels._deliver(destconfig.merge(profile, options), [body]) == DELIVERED
    if not (env["api_url"] and env["api_token"]):
        pytest.skip("delivered; set DF_LIVE_SPLUNK_API_URL and DF_LIVE_SPLUNK_API_TOKEN to search for it")
    query = f'search index={env["index"] or "*"} sourcetype="deceptionfield:ocsf" df_id="{body["id"]}"'
    deadline = time.monotonic() + 120
    while True:
        answer = quiet(lambda: httpx.post(
            env["api_url"].rstrip("/") + "/services/search/jobs/export", timeout=60,
            verify=env["ca_file"] or True, headers={"Authorization": "Bearer " + env["api_token"]},
            data={"search": query, "output_mode": "json", "earliest_time": "-15m", "latest_time": "now"}))
        assert answer.status_code == 200
        if '"result"' in answer.text or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert body["id"] in answer.text
