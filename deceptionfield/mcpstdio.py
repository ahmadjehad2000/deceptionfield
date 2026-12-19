"""`deceptionfield mcp-stdio`: an MCP server on stdio that forwards every message to a manager's `/mcp`.

For MCP clients that only launch local servers. The MCP stdio transport: one JSON-RPC message per line on stdin,
one per line on stdout, and nothing else on stdout; logs go to stderr. Each line is POSTed to the manager with the
API token. A request gets the manager's answer, or a JSON-RPC error with a fixed sentence when the manager refused
or could not be reached; a notification gets no reply. Nothing is kept between messages except the protocol
version the manager agreed to, which is sent back as `MCP-Protocol-Version`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

TIMEOUT = httpx.Timeout(10, read=60)
REFUSED = -32000
LOOPBACK = ("localhost", "127.0.0.1", "::1")


def endpoint(url: str) -> str:
    """The manager's MCP endpoint, from its address or from the endpoint itself."""
    url = url.rstrip("/")
    return url if url.endswith("/mcp") else url + "/mcp"


def _reply(http, target, line, log):
    """The line to write for one input line, or None when nothing is owed."""
    try:
        message = json.loads(line)
    except ValueError:
        message = None  # The manager answers a parse error; that answer is passed on.
    known = isinstance(message, dict)
    message_id = message.get("id") if known else None
    expects = not known or "id" in message
    try:
        response = http.post(target, content=line.encode())
    except httpx.HTTPError as failed:
        log(f"mcp-stdio: manager unreachable ({type(failed).__name__})")
        answer, status = None, "unreachable"
    else:
        status = f"HTTP {response.status_code}"
        try:
            answer = response.json() if response.content else None
        except ValueError:
            answer = None
        if response.status_code >= 400:
            log(f"mcp-stdio: manager answered {status}")
    if not expects:
        return None
    if not isinstance(answer, dict) or answer.get("jsonrpc") != "2.0":
        answer = {"jsonrpc": "2.0", "id": message_id,
                  "error": {"code": REFUSED, "message": f"Manager did not answer the request ({status})"}}
    elif answer.get("id") is None and message_id is not None:
        answer["id"] = message_id  # A refusal before JSON-RPC (token, rate, size) names no request.
    if known and message.get("method") == "initialize":
        agreed = (answer.get("result") or {}).get("protocolVersion")
        if isinstance(agreed, str) and agreed.isascii() and agreed.isprintable():
            http.headers["MCP-Protocol-Version"] = agreed
    return json.dumps(answer)  # Re-encoded: one line, whatever the manager's spacing.


def bridge(url: str, token: str, lines, write, log) -> None:
    """Forward each line of `lines` to the manager at `url`; `write(line)` each reply, `log(text)` to stderr."""
    target = endpoint(url)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    with httpx.Client(timeout=TIMEOUT, headers=headers, follow_redirects=False, trust_env=True) as http:
        for line in lines:
            line = line.strip()
            if not line:
                continue
            reply = _reply(http, target, line, log)
            if reply is not None:
                write(reply)


def main(url: str, token_file: Path) -> int:
    def log(text):
        print(text, file=sys.stderr, flush=True)

    def write(line):
        sys.stdout.buffer.write(line.encode() + b"\n")
        sys.stdout.buffer.flush()

    try:
        token = token_file.read_text("utf-8").strip()
    except OSError as failed:
        log(f"mcp-stdio: cannot read the token file ({type(failed).__name__})")
        return 2
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        log("mcp-stdio: --url must be an http or https address")
        return 2
    if not token or not token.isascii() or any(c.isspace() for c in token):
        log("mcp-stdio: the token file must hold one API token")
        return 2
    if parts.scheme == "http" and parts.hostname not in LOOPBACK:
        log("mcp-stdio: warning: the token is sent without TLS")
    bridge(url, token, (raw.decode("utf-8", "replace") for raw in sys.stdin.buffer), write, log)
    return 0
