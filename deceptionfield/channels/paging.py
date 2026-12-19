"""PagerDuty (Events API v2) and Opsgenie (Alerts API): one alert per incident that mirrors it.

The incident's uid keys the alert (`df-<uid>`: PagerDuty `dedup_key`, Opsgenie `alias`), so `opened`, `raised`
and `reopened` trigger the same alert, `acknowledged` acknowledges it and `resolved` resolves or closes it.
"""
from __future__ import annotations

from .. import destconfig
from . import check_url, each, facts, headline, http_client, http_outcome, link, source

PAGERDUTY_ACTION = {"opened": "trigger", "raised": "trigger", "reopened": "trigger", "acknowledged": "acknowledge",
                    "resolved": "resolve"}
PAGERDUTY_SEVERITY = {"low": "info", "medium": "warning", "high": "error", "critical": "critical"}
OPSGENIE_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}


def _key(body: dict) -> str:
    return f"df-{body['incident']['uid']}"


def pagerduty_event(body: dict, routing_key: str) -> dict:
    action = PAGERDUTY_ACTION[body["event"]]
    event = {"routing_key": routing_key, "event_action": action, "dedup_key": _key(body)}
    if action == "trigger":
        event["payload"] = {
            "summary": headline(body)[:1024], "source": source(body)[:255],
            "severity": PAGERDUTY_SEVERITY[body["snapshot"]["severity"]], "component": "deceptionfield",
            "class": "deception", "custom_details": dict(facts(body)) | {"event": body["event"]},
        }
        url = link(body)
        if url:
            event["links"] = [{"href": url, "text": body["incident"]["ref"]}]
    return event


def opsgenie_call(body: dict) -> tuple[str, str, dict]:
    """(method, path, JSON) of the Alerts API call for this notice."""
    alias, event = _key(body), body["event"]
    if event == "acknowledged":
        return "POST", f"/v2/alerts/{alias}/acknowledge?identifierType=alias", {
            "source": "Deceptionfield", "note": "Acknowledged in Deceptionfield"}
    if event == "resolved":
        return "POST", f"/v2/alerts/{alias}/close?identifierType=alias", {
            "source": "Deceptionfield", "note": "Resolved in Deceptionfield"}
    details = dict(facts(body)) | {"event": event}
    url = link(body)
    if url:
        details["url"] = url
    return "POST", "/v2/alerts", {
        "message": headline(body)[:130], "alias": alias,
        "description": "\n".join(f"{k}: {v}" for k, v in details.items())[:15000],
        "priority": OPSGENIE_PRIORITY[body["snapshot"]["severity"]], "source": "Deceptionfield",
        "entity": source(body)[:512], "tags": ["deceptionfield", event], "details": details,
    }


def send_pagerduty(config: dict, bodies: list[dict]) -> list:
    check_url(config, config["url"])
    key = destconfig.secret(config, "routing_key_file")
    with http_client() as client:
        return each(bodies, lambda item: http_outcome(client.post(config["url"],
                                                                  json=pagerduty_event(item, key)).status_code))


def send_opsgenie(config: dict, bodies: list[dict]) -> list:
    base = config["url"].rstrip("/")
    check_url(config, base)
    headers = {"Authorization": "GenieKey " + destconfig.secret(config, "key_file")}
    with http_client() as client:
        def call(item):
            method, path, payload = opsgenie_call(item)
            return http_outcome(client.request(method, base + path, json=payload, headers=headers).status_code)
        return each(bodies, call)
