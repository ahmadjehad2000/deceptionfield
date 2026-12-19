"""Slack and Teams incoming webhooks. The webhook URL is the secret (`url_file`).

Slack refuses a section whose text is over 3,000 characters and Teams a message over 28 KB, each for good (a
400 is not retried), so the headline, the one part without a bound of its own, is cut to HEADLINE_MAX."""
from __future__ import annotations

import re

from .. import destconfig
from . import check_url, each, facts, headline, http_client, http_outcome, link


HEADLINE_MAX = 2000
SLACK_SECTION_MAX = 3000  # Slack's limit on a section block's text.


def _fit(text: str, limit: int) -> str:
    """`text` in at most `limit` characters, ending in an ellipsis when cut and never inside an escape."""
    if len(text) <= limit:
        return text
    return re.sub(r"&[a-z]{0,3}$", "", text[:limit - 1]) + "\u2026"


def _slack_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_message(body: dict) -> dict:
    """A Slack message: a plain `text` fallback and one mrkdwn section."""
    head = _fit(_slack_text(headline(body)), HEADLINE_MAX)
    lines = [f"*{head}*"]
    lines += [f"{label}: {_slack_text(value)}" for label, value in facts(body)]
    url = link(body)
    if url:
        lines.append(f"<{_slack_text(url)}|Open incident>")
    return {"text": head, "blocks": [{"type": "section", "text": {
        "type": "mrkdwn", "text": _fit("\n".join(lines), SLACK_SECTION_MAX)}}]}


def teams_card(body: dict) -> dict:
    """A Teams message carrying an Adaptive Card 1.4."""
    content = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "text": _fit(headline(body), HEADLINE_MAX), "weight": "Bolder",
                  "size": "Medium", "wrap": True},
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
