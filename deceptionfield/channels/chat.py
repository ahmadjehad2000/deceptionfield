"""Slack and Teams incoming webhooks. The webhook URL is the secret (`url_file`)."""
from __future__ import annotations

from .. import destconfig
from . import check_url, each, facts, headline, http_client, http_outcome, link


def _slack_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_message(body: dict) -> dict:
    """A Slack message: a plain `text` fallback and one mrkdwn section."""
    lines = [f"*{_slack_text(headline(body))}*"]
    lines += [f"{label}: {_slack_text(value)}" for label, value in facts(body)]
    url = link(body)
    if url:
        lines.append(f"<{_slack_text(url)}|Open incident>")
    return {"text": _slack_text(headline(body)),
            "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}}]}


def teams_card(body: dict) -> dict:
    """A Teams message carrying an Adaptive Card 1.4."""
    content = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "text": headline(body), "weight": "Bolder", "size": "Medium", "wrap": True},
                 {"type": "FactSet", "facts": [{"title": label, "value": value} for label, value in facts(body)]}],
    }
    url = link(body)
    if url:
        content["actions"] = [{"type": "Action.OpenUrl", "title": "Open incident", "url": url}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                "contentUrl": None, "content": content}]}


def _send(config: dict, bodies: list[dict], render) -> list:
    url = destconfig.secret(config, "url_file")
    check_url(config, url)
    with http_client() as client:
        return each(bodies, lambda item: http_outcome(client.post(url, json=render(item)).status_code))


def send_slack(config: dict, bodies: list[dict]) -> list:
    return _send(config, bodies, slack_message)


def send_teams(config: dict, bodies: list[dict]) -> list:
    return _send(config, bodies, teams_card)
