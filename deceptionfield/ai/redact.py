"""Redaction of what is sent to a provider, by field and never by pattern.

`data` is a JSON value whose every string sits under a key listed in FIELDS, which says what the string is:
an identifier kind (replaced by a stable placeholder such as `<ip-1>`), `text` (free text that an attacker may have
written: payloads, command lines, user agents) or `plain` (fixed vocabulary of this product: a rule slug, a state).
A string under a key FIELDS does not list is refused (ValueError), so a new field cannot leave by accident.
Numbers, booleans and nulls pass. A list's items take their list's key.

`apply(data, placeholders=..., free_text=...)` returns the outbound value and a Mapping; `Mapping.restore` puts the
real values back into the provider's answer, locally.
"""
from __future__ import annotations

KINDS = ("ip", "host", "user", "email", "client", "site", "sensor", "decoy")
FIELDS = {
    # Identifiers: replaced.
    "peer": "ip", "source_ip": "ip", "ip": "ip",
    "hostname": "host", "host": "host",
    "user": "user", "source_user": "user", "username": "user",
    "email": "email",
    "client": "client", "client_name": "client",
    "site": "site",
    "sensor": "sensor", "source_host": "sensor",
    "decoy": "decoy", "placement": "decoy", "listener": "decoy", "label": "decoy", "item": "decoy", "id": "decoy",
    # Free text an attacker may control: dropped for hosted providers.
    "process": "text", "detail": "text", "user_agent": "text", "path": "text", "query": "text", "note": "text",
    # Fixed vocabulary: sent as it is.
    "rule": "plain", "rule_title": "plain", "severity": "plain", "state": "plain", "resolution": "plain",
    "source_kind": "plain", "action": "plain", "outcome": "plain", "audience": "plain", "attack": "plain",
    "observed": "plain", "opened": "plain", "last_seen": "plain", "month": "plain", "kind": "plain",
    "surface": "plain", "industry": "plain", "size": "plain", "environment": "plain", "template": "plain",
    "recommendations": "plain", "topology": "plain", "preview": "plain", "what": "plain", "how_bad": "plain",
    "playbook_actions": "plain", "as_of": "plain",
}


class Mapping:
    """The placeholders one request used: (kind, value) -> `<kind-n>`."""

    def __init__(self):
        self._of = {}
        self._counts = {}

    def placeholder(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._of:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._of[key] = f"<{kind}-{self._counts[kind]}>"
        return self._of[key]

    def restore(self, value):
        """`value` (a JSON value) with every placeholder in its strings replaced by what it stands for."""
        if isinstance(value, dict):
            return {key: self.restore(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.restore(item) for item in value]
        if isinstance(value, str):
            # Longest first, so `<ip-1>` never eats the start of `<ip-12>`: they differ before the `>` anyway.
            for (_, real), token in sorted(self._of.items(), key=lambda row: -len(row[1])):
                value = value.replace(token, real)
        return value


_DROP = object()


def _walk(value, kind, mapping, placeholders, free_text):
    if kind == "text" and isinstance(value, (dict, list)):
        return value if free_text else _DROP  # A whole subtree of free text: kept or dropped as one.
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            made = _walk(item, FIELDS.get(key) if isinstance(key, str) else None, mapping, placeholders, free_text)
            if made is not _DROP:
                out[key] = made
        return out
    if isinstance(value, list):
        return [made for made in (_walk(item, kind, mapping, placeholders, free_text) for item in value)
                if made is not _DROP]
    if value is None or isinstance(value, (bool, int, float)):
        return _DROP if kind == "text" and not free_text else value
    if not isinstance(value, str) or kind is None:
        raise ValueError("AI input holds a value under a field that redaction does not know")
    if kind == "text":
        return value if free_text else _DROP
    if kind == "plain" or not placeholders or value == "":
        return value
    return mapping.placeholder(kind, value)


def apply(data: dict, *, placeholders: bool, free_text: bool) -> tuple[dict, Mapping]:
    """(outbound data, mapping). With `placeholders`, identifiers become placeholders; without `free_text`, text
    fields are left out altogether. ValueError for a string under an unknown field, whatever the flags."""
    mapping = Mapping()
    return _walk(data, "plain", mapping, placeholders, free_text), mapping
