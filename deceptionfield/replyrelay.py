"""The decoy-reply relay (DOC-002): on Docker Compose the manager has no route out, so it asks the ai-worker, which
has, to write a decoy's reply (replies.py). The two share a network of their own (`ai`, internal) and nothing else
reaches the relay.

- The ai-worker serves `POST /replies` on DF_AI_RELAY_LISTEN (host:port). The body is `{surface, input, persona}`;
  the answer `{text}` ("" for none). The worker picks the self-hosted provider itself, as replies.provider_name()
  says, so the manager never names one, and it never calls a hosted provider.
- The manager posts there when DF_AI_RELAY (the URL) is set, and otherwise calls the provider itself (an install
  without Compose). The day's budget, the cache and the cap on replies at once stay with the manager.
- Requests carry a key both derive from the manager's secret key (`secret_file`): no new secret to set up.
- Neither side logs what an intruder typed.
"""
import hashlib
import hmac
import json
import logging
import os
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

logger = logging.getLogger(__name__)
PATH = "/replies"
BODY_MAX = 32 * 1024
SLACK = 0.5  # The worker gives the provider this much less than the manager gives the worker.


class RelayIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    surface: Literal["shell", "http", "pop3", "ai-api"]
    input: str = Field(max_length=2048)
    persona: dict[str, str] = Field(default_factory=dict, max_length=8)


def key() -> str:
    from django.conf import settings
    return hmac.new(settings.SECRET_KEY.encode(), b"deceptionfield ai relay v1", hashlib.sha256).hexdigest()


def url() -> str:
    """The relay the manager asks, or "" to call the provider itself."""
    return os.environ.get("DF_AI_RELAY", "").strip()


# --- The manager's side ------------------------------------------------------------------------------------------

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # An internal name: never through a proxy.


def ask(surface: str, text: str, persona: dict, timeout: float) -> str:
    """The relay's reply, or "" when it has none, is busy, refuses or does not answer in time."""
    body = json.dumps({"surface": surface, "input": text, "persona": persona}).encode()
    request = urllib.request.Request(url(), data=body, method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key()}"})
    try:
        with _opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                return ""
            found = json.loads(response.read(BODY_MAX * 2))
    except (urllib.error.URLError, OSError, ValueError) as error:
        logger.warning("Decoy reply relay %s did not answer: %s", url(), type(error).__name__)
        return ""
    text = found.get("text") if isinstance(found, dict) else None
    return text if isinstance(text, str) else ""


# --- The ai-worker's side ----------------------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "deceptionfield-relay"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002 - BaseHTTPRequestHandler's name
        pass  # The request line holds nothing, but the default log goes to stderr unasked.

    def _answer(self, status, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._answer(404, {"detail": "Not found"})

    def do_POST(self):
        from django.db import connections

        from . import replies
        try:
            if self.path != PATH:
                return self._answer(404, {"detail": "Not found"})
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode(), f"Bearer {key()}".encode()):
                return self._answer(401, {"detail": "Unauthorized"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._answer(411, {"detail": "Length required"})
            if not 0 < length <= BODY_MAX:
                return self._answer(413, {"detail": "Too large"})
            try:
                wanted = RelayIn.model_validate_json(self.rfile.read(length))
            except ValidationError:
                return self._answer(422, {"detail": "Invalid request"})
            if not replies.slots.acquire(blocking=False):
                return self._answer(503, {"detail": "Busy"})
            try:
                text = replies.write(wanted.surface, wanted.input, wanted.persona, replies.TIMEOUT - SLACK)
            finally:
                replies.slots.release()
            return self._answer(200, {"text": text})
        finally:
            connections.close_all()  # This thread's own: the next request may come on another.


def server(listen: str) -> ThreadingHTTPServer:
    host, _, port = listen.rpartition(":")
    made = ThreadingHTTPServer((host or "0.0.0.0", int(port)), _Handler)
    made.daemon_threads = True
    return made


def start(listen: str) -> ThreadingHTTPServer:
    """Serve the relay on `listen` in a background thread of the ai-worker."""
    made = server(listen)
    threading.Thread(target=made.serve_forever, name="reply-relay", daemon=True).start()
    logger.info("Decoy reply relay listening on %s", listen)
    return made
