"""SIEM types, for records and notices alike: syslog (CEF in RFC 5424; over UDP one message per datagram, over
TCP or TLS framed as the profile's `framing` says: `octet-counting`, RFC 5425 and RFC 6587's first method, the
default, or `newline`, RFC 6587's second method, for a receiver that reads a stream line by line, as a Splunk TCP
input and a Wazuh manager do) and Splunk HEC (one batch per request, `fields.df_id` per event)."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone

import httpx

from .. import destconfig, ocsf
from ..tripwires import UNKNOWN_SOURCE
FINISH = 10  # Seconds to wait for a syslog receiver to close after everything is sent.

from . import HEALTH, check_host, check_url, headline, http_client, http_outcome, link, title, unreachable

CEF_SEVERITY = {"low": 3, "medium": 5, "high": 8, "critical": 10}
SYSLOG_LEVEL = {"low": 5, "medium": 4, "high": 3, "critical": 2}  # notice, warning, error, critical.
FACILITY = 16  # local0.
SEVERITY_OF = {number: name for name, number in ocsf.SEVERITY_ID.items()}
HELD_BACK = ("delayed", "HEC batch held back by a rejected event")
ACCEPTED = ("acknowledged", "")


def _header(value) -> str:
    return re.sub(r"[\r\n]+", " ", str(value)).replace("\\", "\\\\").replace("|", "\\|")


def _value(value) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


def _severity(body: dict) -> str:
    if "snapshot" in body:
        return body["snapshot"]["severity"]
    if body.get("schema") == HEALTH:
        return body["severity"]
    return SEVERITY_OF.get((body.get("ocsf") or {}).get("severity_id"), "low")


def cef(body: dict) -> str:
    """The body as one CEF line: a notice as `incident-<event>`, a record as `observation`, a health record as
    `health-<what it is about>`."""
    found = body.get("ocsf") or {}
    if "incident" in body:  # A notice.
        incident = body["incident"]
        signature, name = f"incident-{body['event']}", title(body)
        fields = {"rt": found.get("time"), "externalId": incident["uid"], "act": body["event"],
                  "cs1Label": "incident", "cs1": incident["ref"], "msg": headline(body)}
        if incident["source_kind"] != "peer":
            fields["dvchost"] = incident["source"]
        elif incident["source"] != UNKNOWN_SOURCE:
            fields["src"] = incident["source"]
        if incident["source_user"]:
            fields["suser"] = incident["source_user"]
        url = link(body)
        if url:
            fields["request"] = url
    elif body.get("schema") == HEALTH:
        what = body["health"]
        signature, name = f"health-{what['kind']}", body["title"]
        fields = {"rt": int(datetime.fromisoformat(body["observed"]).timestamp() * 1000), "externalId": body["id"],
                  "dvchost": body["sensor"], "act": "health", "outcome": what["state"],
                  "cs1Label": "client", "cs1": body["client"], "cs2Label": "subject", "cs2": what["subject"],
                  "cs3Label": "previous", "cs3": what["previous"]}
    else:  # A record.
        signature = "observation"
        name = title(body) if found else f"Observation {body['action']} {body['outcome']}"
        fields = {"rt": int(datetime.fromisoformat(body["observed"]).timestamp() * 1000), "externalId": body["id"],
                  "src": body["peer"], "dvchost": body["sensor"], "act": body["action"], "outcome": body["outcome"]}
        if found:
            fields |= {"cs1Label": "incident", "cs1": found["finding_info"]["uid"]}
        actor, planted, token = body.get("actor") or {}, body.get("planted") or {}, body.get("token") or {}
        fields |= {"suser": actor.get("user"), "sproc": actor.get("process"), "spid": actor.get("pid")}
        if body.get("placement"):
            fields |= {"cs4Label": "placement", "cs4": body["placement"]}
        if body.get("decoy", {}).get("file"):
            fields |= {"fname": body["decoy"]["file"]}
        if planted:
            fields |= {"cs2Label": "stolenFrom", "cs2": planted["sensor"]}
        if token:
            fields |= {"cs3Label": "token", "cs3": token["label"]}
    extension = " ".join(f"{key}={_value(value)}" for key, value in fields.items() if value not in (None, ""))
    head = ["CEF:0", "Deceptionfield", "Deceptionfield", ocsf.PRODUCT_VERSION, signature, name,
            CEF_SEVERITY[_severity(body)]]
    return "|".join(_header(part) for part in head) + "|" + extension


def _hostname() -> str:
    name = re.sub(r"[^\x21-\x7e]", "", socket.gethostname())[:255]
    return name or "-"


def frame(message: bytes, *, udp: bool = False, level: int = 5, newline: bool = False) -> bytes:
    """`message` under an RFC 5424 header: over UDP alone; over TCP or TLS with its RFC 5425 octet count in
    front, or with `newline` ended by a line feed instead (a message holds none: `cef` escapes them)."""
    stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    line = f"<{FACILITY * 8 + level}>1 {stamp} {_hostname()} deceptionfield - CEF - ".encode() + message
    if udp:
        return line
    if newline:
        return line.replace(b"\r", b" ").replace(b"\n", b" ") + b"\n"
    return str(len(line)).encode() + b" " + line


def _finish(conn: socket.socket) -> None:
    """Half-close, then read until the receiver closes. Closing with bytes unread (a TLS 1.3 session ticket, say)
    resets the connection, and a reset can drop what the receiver has not read yet. A receiver that keeps the
    connection open past the timeout has had everything sent: that counts as written."""
    conn.shutdown(socket.SHUT_WR)
    end = time.monotonic() + FINISH
    try:
        while conn.recv(4096) and time.monotonic() < end:  # A receiver that drips bytes cannot hold the worker.
            pass
    except TimeoutError:
        pass


def send_syslog(config: dict, bodies: list[dict]) -> list:
    check_host(config)
    udp = config["transport"] == "udp"
    newline = config.get("framing") == "newline"
    messages = [frame(cef(item).encode(), udp=udp, level=SYSLOG_LEVEL[_severity(item)], newline=newline)
                for item in bodies]
    host, port = config["host"], config["port"]
    try:
        if udp:
            family, kind, proto, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
            with socket.socket(family, kind, proto) as sock:
                sock.settimeout(10)
                for message in messages:
                    sock.sendto(message, address)
        else:
            with socket.create_connection((host, port), timeout=10) as raw:
                if config["transport"] == "tls":
                    cafile = destconfig.file_path(config, "ca_file") if config.get("ca_file") else None
                    with ssl.create_default_context(cafile=cafile).wrap_socket(raw, server_hostname=host) as conn:
                        conn.sendall(b"".join(messages))
                        _after_sending(conn)
                else:
                    raw.sendall(b"".join(messages))
                    _after_sending(raw)
    except OSError as error:
        return [unreachable(error)] * len(bodies)
    return [("written", "")] * len(bodies)


def _after_sending(conn: socket.socket) -> None:
    """Everything was sent: an error while closing (a reset from a receiver that closed with data unread, say)
    does not unsend it, so the batch stays written rather than being sent again."""
    try:
        _finish(conn)
    except OSError:
        pass


def _seconds(body: dict) -> float:
    if "observed" in body:
        return datetime.fromisoformat(body["observed"]).timestamp()
    return (body.get("ocsf") or {}).get("time", 0) / 1000


def hec_payload(bodies: list[dict], *, sourcetype: str = "deceptionfield:ocsf", index: str | None = None) -> bytes:
    """HEC events, one per line; `fields.df_id` is the body's id, the same on every retry, to deduplicate by.
    `host` is the manager's own name: without it Splunk files the event under the collector's address."""
    events = []
    host = _hostname()
    for item in bodies:
        event = {"time": _seconds(item), "host": host, "source": "deceptionfield", "sourcetype": sourcetype,
                 "event": item, "fields": {"df_id": item["id"]}}
        if index:
            event["index"] = index
        events.append(json.dumps(event, separators=(",", ":")))
    return "\n".join(events).encode()


def send_hec(config: dict, bodies: list[dict]) -> list:
    check_url(config, config["url"])
    headers = {"Authorization": "Splunk " + destconfig.secret(config, "token_file"),
               "Content-Type": "application/json"}
    options = config.get("options") or {}
    payload = hec_payload(bodies, sourcetype=options.get("sourcetype", "deceptionfield:ocsf"),
                          index=options.get("index"))
    with http_client(config) as client:
        try:
            response = client.post(config["url"], content=payload, headers=headers)
        except (httpx.TransportError, OSError) as error:
            return [unreachable(error)] * len(bodies)
    if response.status_code == 400:
        try:
            reply = response.json()
        except ValueError:
            reply = None
        code = reply.get("code") if isinstance(reply, dict) else None
        if type(code) is int:
            bad = reply.get("invalid-event-number")
            rejected = ("rejected", f"HEC code {code}")
            if type(bad) is int and 0 <= bad < len(bodies):
                # Splunk indexed the events before the invalid one and none after it.
                return [ACCEPTED] * bad + [rejected] + [HELD_BACK] * (len(bodies) - bad - 1)
            return [rejected] * len(bodies)
    return [http_outcome(response)] * len(bodies)
