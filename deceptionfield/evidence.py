"""A finding's evidence as typed facts: what the API returns (api.schemas.FindingEvidence) and the console shows.

Everything here is read from what is already stored: the observation, the manifest revision it was made under,
and, for a token, its hit. A hit's `detail` is an allowlist written at ingest (never a cookie, an Authorization
header, a query value, a message or a presented key), and so is a network observation's (contracts.Detail: what
the client sent, cut and reduced to printable text by the sensor and again at ingest, never a password). A
token's lure (its bait secret, an AD token's
signing key) is never read here at all.

`labels` says whether the reader may know how a token is configured: its label (the operator's note on where it
is planted) and the identifier its hits are matched by. A reader whose strongest role on the site is viewer may
not, as on the token list, and gets the token's kind only; of a provider's log event they do not get who the
caller was (the honey principal itself, its account and the role it came through) either.
"""
from . import aitraps, breadcrumbs, canaries, credentials, intelligence, onboarding, tripwires
from .models import CanaryHit, Payload
from .rules import lookup
from .services import placement


def _technique_name(tid):
    from .insights import technique  # Here, not at the top: evidence loads early and insights is heavy.
    return technique(tid)[0]


TEXT_MAX = 512  # Characters of any one text; ingest already cuts shorter (256, or 80 for a tool argument).
ITEMS_MAX = 32  # Entries of any one list.
FAMILIES = ("network", "endpoint", "token", "cloud", "identity", "ai")
# Of a log hit's detail, who the caller was: it names the honey principal, so a viewer does not get it.
CALLER_FIELDS = ("principal", "principal_id", "account", "issuer")
PROVIDERS = {"aws_key": "aws", "azure_app": "azure", "gcp_key": "gcp", "gcp_secret": "gcp", "gcp_bucket": "gcp",
             "entra_user": "entra", "ad_user": "ad"}
_FAMILY = {**dict.fromkeys(tripwires.URL_KINDS, "token"), **dict.fromkeys(tripwires.CLOUD_KINDS, "cloud"),
           **dict.fromkeys(tripwires.IDENTITY_KINDS, "identity"), **dict.fromkeys(tripwires.AI_KINDS, "ai")}


def sees_labels(role):
    """Whether a site role may know a token's label and identifier: every role but viewer."""
    return role is not None and role != "viewer"


def _text(value):
    """A stored value as bounded text; "" for nothing. Numbers (a Windows event id) are written out."""
    if value is None or isinstance(value, (bool, dict, list)):
        return ""
    return str(value)[:TEXT_MAX]


def _pairs(mapping):
    """A stored mapping as bounded {name, value} rows, by name (the database keeps no order of its own); rows
    without a name or a value are left out."""
    if not isinstance(mapping, dict):
        return []
    rows = [{"name": _text(name), "value": _text(value)} for name, value in sorted(mapping.items())]
    return [row for row in rows if row["name"] and row["value"]][:ITEMS_MAX]


def _names(values):
    return [_text(value) for value in values if _text(value)][:ITEMS_MAX] if isinstance(values, list) else []


def token_block(hit, labels):
    """The token behind a hit: its kind always, its label and identifier only for a reader who may know them."""
    token = hit.token
    return {"kind": token.kind, "label": token.label if labels else None,
            "identifier": (token.match or None) if labels else None,
            "repeats": hit.folded, "preview": hit.preview or None}


def _decoy(obs):
    """The decoy an agent's observation is about, from the manifest revision it was observed under."""
    manifest = obs.revision.manifest
    listener = next((row for row in manifest.get("listeners", []) if row.get("id") == obs.listener), {})
    item = placement(obs.revision, obs.placement) if obs.placement else {}
    return {"listener": obs.listener, "protocol": _text(listener.get("protocol")), "port": listener.get("port"),
            "placement": obs.placement or None, "title": _text(item.get("title")) or None,
            "owner": _text(item.get("owner")) or None, "audience": obs.audience or None,
            "path": item.get("path"), "file_name": item.get("file_name"),
            "file_location": item.get("file_location"), "exception": obs.exception or None,
            "session": str(obs.lineage) if obs.lineage else None}


def _actor(obs):
    actor = obs.actor or {}
    return {"user": _text(actor.get("user")) or None, "process": _text(actor.get("process")) or None,
            "pid": actor.get("pid") if isinstance(actor.get("pid"), int) else None}


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _request(detail):
    """The HTTP facts a hit kept, or None when it kept none (a DNS query, a log event, an MCP message)."""
    block = {"method": _text(detail.get("method")) or None, "path": _text(detail.get("path")) or None,
             "query_names": _names(detail.get("query_names")), "user_agent": _text(detail.get("user_agent")) or None,
             "referer": _text(detail.get("referer")) or None, "headers": _pairs(detail.get("headers"))}
    return {**block, "authorization": None, "body": None} if any(block.values()) else None


def _decoy_request(obs, decoy):
    """The HTTP request a decoy listener kept (an observation's `detail.http`), or None when it kept none."""
    kept = (obs.detail or {}).get("http")
    if not isinstance(kept, dict):
        return None
    headers = kept.get("headers") if isinstance(kept.get("headers"), dict) else {}
    body = None
    if kept.get("body_bytes") or kept.get("body_declared"):
        body = {"bytes": _number(kept.get("body_bytes")) or 0, "declared": _number(kept.get("body_declared")),
                "sha256": _text(kept.get("body_sha256")) or None, "excerpt": _text(kept.get("body_excerpt")) or None,
                "redacted": kept.get("redacted") is True}
    return {"method": obs.action, "path": _text(kept.get("path")) or decoy["path"],
            "query_names": _names(kept.get("query_names")), "user_agent": _text(headers.get("user-agent")) or None,
            "referer": _text(headers.get("referer")) or None,
            "headers": _pairs({name: value for name, value in headers.items() if name not in ("user-agent", "referer")}),
            "authorization": _text(kept.get("auth")) or None, "body": body, "local": _text(kept.get("local")) or None,
            "generated": kept.get("generated") is True}


def _connection(obs):
    """What a TCP decoy kept of the connection (an observation's `detail.stream`), or None."""
    kept = (obs.detail or {}).get("stream")
    if not isinstance(kept, dict):
        return None
    return {"bytes_in": _number(kept.get("bytes_in")) or 0, "bytes_out": _number(kept.get("bytes_out")) or 0,
            "duration_ms": _number(kept.get("duration_ms")) or 0, "truncated": kept.get("truncated") is True,
            "excerpt": _text(kept.get("excerpt")) or None, "hex": _text(kept.get("hex")) or None,
            "sha256": _text(kept.get("sha256")) or None, "redacted": kept.get("redacted") is True,
            "client_version": _text(kept.get("client_version")) or None,
            "local": _text(kept.get("local")) or None, "facts": _pairs(kept.get("facts")),
            "tool_fingerprint": _text(kept.get("tool_fp")) or None, "tool": credentials.tool(obs.detail or {})}


def _credential(obs):
    """The sign-in tried on a decoy (an observation's `detail.credential`), or None. Never a password: its
    length, keyed digest and shape; whether an encrypted cleartext is held (shown only through an audited
    reveal); of a challenge-response, only whether it matched a planted password and a keyed fingerprint."""
    kept = (obs.detail or {}).get("credential")
    if not isinstance(kept, dict):
        return None
    shape = kept.get("shape") if isinstance(kept.get("shape"), dict) else None
    ntlm = kept.get("ntlm") if isinstance(kept.get("ntlm"), dict) else None
    return {"method": _text(kept.get("method")), "username": _text(kept.get("username")) or None,
            "password_length": _number(kept.get("password_length")),
            "password_digest": _text(kept.get("password_digest")) or None,
            "domain": _text(kept.get("domain")) or None, "workstation": _text(kept.get("workstation")) or None,
            "client_name": _text(kept.get("client_name")) or None,
            "shape": {"length": _number(shape.get("length")) or 0, "classes": _text(shape.get("classes")),
                      "mask": _text(shape.get("mask"))} if shape else None,
            "common": kept.get("common") is True, "match": _text(kept.get("match")) or None,
            "ntlm": {"version": _text(ntlm.get("version")), "flags": _text(ntlm.get("flags")),
                     "os": _text(ntlm.get("os")) or None} if ntlm else None,
            "scheme": _text(kept.get("scheme")) or None, "response_fingerprint": _text(kept.get("response_fp")) or None,
            "cleartext_held": bool(kept.get("secret_enc")), "breadcrumb": _breadcrumb(obs, kept.get("match"))}


def decoy_file(obs) -> dict | None:
    """The decoy file an observation is about: its title, its name and its location (contracts.FileLocation), each
    when known; None for any other observation. An edit of a profile has no file of its own, so no name."""
    if not getattr(obs, "placement", None):
        return None
    item = placement(obs.revision, obs.placement)
    if not item.get("file_name"):
        return None
    found = {"title": _text(item.get("title")), "file": "" if item.get("edit") else _text(item["file_name"]),
             "location": _text(item.get("file_location"))}
    return {key: value for key, value in found.items() if value} or None


def planted(obs) -> dict | None:
    """The breadcrumb whose password an observation's sign-in used, as `_breadcrumb` says it."""
    credential = (obs.detail or {}).get("credential") if isinstance(obs.detail, dict) else None
    return _breadcrumb(obs, credential.get("match")) if isinstance(credential, dict) else None


def _breadcrumb(obs, label):
    """The breadcrumb a sign-in's password came from (breadcrumbs.located): its item, the host it was planted on,
    which was read, and the file; None for any other sign-in."""
    found = breadcrumbs.located(label)
    if found is None:
        return None
    item_id, host = found
    row = next((row for row in onboarding.plan_for(obs.sensor.site.client)
                if isinstance(row, dict) and row.get("id") == item_id), {})
    return {"item": item_id, "host": host, "file": _text(row.get("filename")) or None,
            "title": _text(row.get("title")) or None}


def _session(obs):
    """What a client did in a decoy that kept it talking (research capture), or None."""
    kept = (obs.detail or {}).get("session")
    if not isinstance(kept, dict):
        return None
    files = [{"name": _text(f.get("name")), "size": _number(f.get("size")) or 0, "sha256": _text(f.get("sha256")) or None}
             for f in kept.get("files", []) if isinstance(f, dict)][:ITEMS_MAX] if isinstance(kept.get("files"), list) else []
    commands = [_text(c) for c in kept.get("commands", [])][:64] if isinstance(kept.get("commands"), list) else []
    return {"commands": commands, "urls": _names(kept.get("urls")), "files": files,
            "exploit": _text(kept.get("exploit")) or None, "logged_in": kept.get("logged_in") is True,
            "cast": cast_frames(kept)}


def cast_frames(kept):
    """A stored session's terminal frames, checked again: in order, within the bounds, printable."""
    from . import capture
    frames = kept.get("cast") if isinstance(kept, dict) else None
    if not isinstance(frames, list):
        return []
    ok = [f for f in frames if isinstance(f, dict) and isinstance(f.get("t"), int) and f.get("k") in ("i", "o")
          and isinstance(f.get("d"), str)]
    return capture.cast((f["t"], f["k"], f["d"]) for f in sorted(ok, key=lambda f: f["t"]))


def asciicast(finding):
    """The finding's research session as an asciinema v2 recording (text), or None without frames. A typed line
    is an "i" event and is also echoed as output, as a terminal would show it."""
    import json
    obs = finding.evidence
    frames = cast_frames((obs.detail or {}).get("session"))
    if not frames:
        return None
    header = {"version": 2, "width": 120, "height": 40, "timestamp": int(obs.observed.timestamp()),
              "title": f"Deceptionfield finding {finding.pk} on {obs.sensor_id}",
              "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"}}
    lines = [json.dumps(header)]
    for frame in frames:
        at = round(frame["t"] / 1000, 3)
        if frame["k"] == "i":
            lines.append(json.dumps([at, "i", frame["d"]]))
            lines.append(json.dumps([at, "o", frame["d"] + "\r\n"]))
        else:
            lines.append(json.dumps([at, "o", frame["d"]]))
    return "\n".join(lines) + "\n"


def _payload(obs):
    """A payload the fetch worker retrieved for a session (fetcher.py), or None. Read from the payload's row, so
    the lookups are the latest."""
    kept = (obs.detail or {}).get("payload")
    if not isinstance(kept, dict):
        return None
    row = Payload.objects.filter(pk=_text(kept.get("sha256"))).first()
    if row is None:
        return None
    found = row.indicators if isinstance(row.indicators, dict) else {}
    return {"url": _text(kept.get("url")), "uploaded": _text(kept.get("uploaded")) or None, "sha256": row.sha256, "sha1": row.sha1, "md5": row.md5, "size": row.size,
            "kind": row.kind, "arch": row.arch or None, "urls": _names(found.get("urls")),
            "ips": _names(found.get("ips")), "domains": _names(found.get("domains")),
            "lookups": row.lookups if isinstance(row.lookups, dict) else {}, "stored": row.stored}


def _lookup(detail):
    return {"name": _text(detail.get("qname")), "type": _text(detail.get("qtype")),
            "labels": _names(detail.get("labels"))}


def _log(kind, detail, labels):
    """A provider's or a domain controller's log event. `event` is the provider's name for what was done (an AWS
    event name, a GCP method, a Windows event id); a field the provider's log has none of is null. Who the caller
    was names the honey principal, so, like the token's identifier, only a reader with `labels` gets it."""
    def field(name):
        return _text(detail.get(name)) or None

    def caller(name):
        return field(name) if labels and name in CALLER_FIELDS else None

    return {"provider": PROVIDERS[kind], "event": field("event") or field("method"), "service": field("service"),
            "region": field("region"), "user": field("user"), "application": field("app"),
            "client_application": field("client_app"), "service_principal": field("service_principal"),
            "resource": field("resource"), "user_agent": field("user_agent"), "error": field("error"),
            "event_id": field("event_id"), "reported_by": field("reported_by"),
            "principal_type": field("principal_type"), "principal": caller("principal"),
            "principal_id": caller("principal_id"), "account": caller("account"), "issuer": caller("issuer"),
            "location": field("location"), "os": field("os"), "browser": field("browser")}


def _agent(kind, detail):
    """What an AI-agent tripwire kept: the protocol request, a called tool with its arguments (each value already
    cut at ingest), the client's own name, whether a presented key was the bait key (never the key), whose API a
    honey key's path belongs to, and who a canary document's reader says it is."""
    arguments = detail.get("arguments")
    count = detail.get("argument_count")
    path = detail.get("path") if isinstance(detail.get("path"), str) else ""
    return {"request": _text(detail.get("request")) or None, "tool": _text(detail.get("tool")) or None,
            "arguments": _pairs(arguments),
            "argument_count": count if isinstance(count, int) and not isinstance(count, bool) else None,
            "client": _text(detail.get("client")) or None, "key": _text(detail.get("key")) or None,
            "api_family": aitraps.llm_family(path) if kind == "llm_key" else None,
            "form": _text(detail.get("form")) or None, "reader": _text(detail.get("reader")) or None,
            "model": _text(detail.get("model")) or None, "message_count": _number(detail.get("message_count")),
            "tool_count": _number(detail.get("tool_count")),
            "stream": detail.get("stream") if isinstance(detail.get("stream"), bool) else None,
            "max_tokens": _number(detail.get("max_tokens")), "skill": _text(detail.get("skill")) or None,
            "part_count": _number(detail.get("part_count")), "part_bytes": _number(detail.get("part_bytes"))}


def detail_rows(detail):
    """A network observation's detail as (name, text) rows for the observation page; [] when it has none."""
    if not isinstance(detail, dict):
        return []
    rows = []
    for block, title in (("credential", "Sign-in tried"), ("http", "Request"), ("stream", "Connection"),
                         ("session", "Session")):
        part = {key: value for key, value in (detail.get(block) or {}).items() if key != "secret_enc"} \
            if isinstance(detail.get(block), dict) else None
        for name, value in (part.items() if isinstance(part, dict) else ()):
            if isinstance(value, dict):
                rows += [(f"{title}: {name} {key}", _text(text)) for key, text in sorted(value.items())]
            elif isinstance(value, list):
                rows.append((f"{title}: {name.replace('_', ' ')}", ", ".join(_names(value))))
            elif value not in ("", None, False):
                rows.append((f"{title}: {name.replace('_', ' ')}", "yes" if value is True else _text(value)))
    return [row for row in rows if row[1]][:ITEMS_MAX * 2]


def of(finding, labels, staff=False):
    """The evidence of `finding` (with `evidence__sensor` and `evidence__revision` loaded) for a reader who may
    (`labels`) or may not know how a token is configured. `staff`: one of the provider's own people, who may see across clients."""
    from . import elsewhere
    obs = finding.evidence
    rule = lookup(finding.rule)  # A row from before rules were fixed may name one that no longer exists.
    hit = None
    if obs.provenance == canaries.PROVENANCE:
        hit = CanaryHit.objects.select_related("token").filter(observation=obs).first()
    kind = hit.token.kind if hit else None
    detail = hit.detail if hit and isinstance(hit.detail, dict) else {}
    if hit or obs.provenance == canaries.PROVENANCE:
        family = _FAMILY.get(kind, "token")
    else:
        family = "endpoint" if obs.actor or _decoy(obs)["protocol"] == "file" else "network"
    agent_side = family in ("network", "endpoint")
    decoy = _decoy(obs) if agent_side and obs.provenance != elsewhere.PROVENANCE else None
    return {
        "finding": finding.pk, "incident": finding.incident_id, "rule": finding.rule, "family": family,
        "explanation": finding.reason, "event_id": obs.event_id, "observed": obs.observed, "received": obs.ingested,
        "site": obs.sensor.site_id, "sensor": obs.sensor_id if agent_side and obs.provenance != elsewhere.PROVENANCE else None,
        "action": obs.action, "outcome": obs.outcome,
        "source": None if obs.peer == tripwires.UNKNOWN_SOURCE and family in ("cloud", "identity") else obs.peer,
        "source_topology": obs.peer_topology,
        "attribution": intelligence.attribution(obs, canaries.evidence(obs) if hit else None),
        "attack": list(rule.attack) if rule else [], "references": list(rule.references) if rule else [],
        "attack_names": {t: _technique_name(t) for t in (rule.attack if rule else ())},
        "decoy": decoy,
        "actor": _actor(obs) if family == "endpoint" and obs.actor else None,
        "token": token_block(hit, labels) if hit else None,
        "request": _request(detail) if family in ("token", "ai") else
                   _decoy_request(obs, decoy) if family == "network" else None,
        "connection": _connection(obs) if family == "network" else None,
        "credential": _credential(obs) if family == "network" else None,
        "session": _session(obs) if family == "network" else None,
        "payload": _payload(obs) if family == "network" else None,
        "lookup": _lookup(detail) if kind == "dns" else None,
        "log": _log(kind, detail, labels) if family in ("cloud", "identity") else None,
        "agent": _agent(kind, detail) if family == "ai" else None,
        "elsewhere": elsewhere.link(obs, staff) if family == "network" else None,
    }
