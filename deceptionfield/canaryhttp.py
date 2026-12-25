"""The public URL canary route, /c/<ident>[/<anything>]: no session, no CSRF, no cookie, and no existence oracle.

Unknown, malformed, disabled and DNS idents answer exactly as a `notfound` token; a disabled `gif` token still
answers the GIF. Every request makes the same one indexed lookup. The response's close() only queues the hit;
one background thread records it, so neither this answer nor the connection's next one waits on the database.
A hit keeps only the allowlist in url_detail: never cookies, Authorization or query values.

The tripwire ingest route, POST /t/<ident>/event, takes log events about a honey identity from a forwarder (the
AD kit's, or any other): JSON `{event_id, time, source, user}` and optionally `event` (a Windows event id),
signed with the token's HMAC key exactly as channels/webhook.py signs (`X-DF-Timestamp`, `X-DF-Signature`).
Without a good signature and a fresh timestamp it answers as an unknown URL does, whatever the ident: no
existence oracle here either. A signed event is recorded before the answer (204), so a forwarder that got no 204
sends it again, and the event id makes the second one count for nothing.

The AI-agent tripwires (aitraps.py) are four more routes, one per kind: /m/<ident> (a decoy MCP server),
/l/<ident>/... (a honey LLM key's endpoint), /d/<ident>/... (a canary document's call-home URL) and
/a/<ident>/... (a decoy agent card and its task endpoint). An ident that is not an active token of the route's
kind is answered exactly as an unknown URL token is, whatever the method, the path below it or the body: one
indexed lookup, then `_not_found`. A body is read up to aitraps.BODY_MAX bytes and parsed only by aitraps, which
never raises on it; a body that is too long or is not JSON is still a hit, because the path alone names the token.
Hits are queued as URL hits are, except that a hit of the same token and outcome as one queued under COALESCE
seconds ago is not queued again: a flood of one outcome cannot fill the queue and push out another. Of a request
they keep `_caller` (the user agent and three headers) and what aitraps cut out of it: never the Authorization
header, an API key, or a body. The agent card names its own endpoint, so it is served only while a base URL is
configured (canaries.base_url), never from the request's Host header.
"""
import base64
import json
import logging
import queue
import threading
import time
from collections import OrderedDict
from functools import partial
from ipaddress import ip_address
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from django.core.exceptions import RequestDataTooBig
from django.db import close_old_connections
from django.http import HttpResponse, HttpResponseNotAllowed
from django.http.request import UnreadablePostError
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from . import aitraps, canaries, cloud, config, reachability, tripwires
from .channels import webhook
from .models import CanaryToken

log = logging.getLogger(__name__)
GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==")  # 1x1 transparent, 43 bytes.
NOT_FOUND = (b'<!doctype html>\n<html lang="en">\n<head>\n  <title>Not Found</title>\n</head>\n<body>\n'
             b"  <h1>Not Found</h1><p>The requested resource was not found on this server.</p>\n</body>\n</html>\n")
METHODS = ("GET", "HEAD")
HEADERS = ("Accept-Language", "X-Forwarded-For", "Via")  # The only request headers a hit keeps.
TEXT_MAX = 256
QUERY_NAMES, QUERY_NAME_MAX = 20, 64
QUEUE_SIZE = 1000  # Hits waiting to be recorded; more are dropped and counted.
COALESCE = 1.0  # Seconds in which a keyed hit (an AI-agent tripwire's) is not queued a second time.
COALESCE_KEYS = 1024  # Keys remembered for that; the one queued longest ago goes first.
DROP_LOG_EVERY = 60  # Seconds between warnings about dropped hits.
EVENT_BODY_MAX = 4096  # Bytes of an ingest body; a longer one is answered as unknown.
NO_KEY = b"no such token"  # Signed against when the ident has no key, so that case costs what a wrong key costs.
TICKET_EVENT = 4769  # A Kerberos service ticket request: the Kerberoasting signal.


class Recorder:
    """Records queued hits on one daemon thread. States: "stopped" (no worker) and "running" (a live worker).

    The first submit starts the worker. A failing hit is logged and skipped; if the worker still dies (a
    BaseException), its exit sets "stopped" and the next submit starts a new one.

    submit() never waits: a full queue drops the hit and counts it, with a warning at most once a DROP_LOG_EVERY.
    A hit submitted with a `key`, its (ident, outcome, source), is skipped when one of the same key was submitted
    under `coalesce` seconds ago; record() would only have folded it. Another outcome or source is another key.
    Hits still queued when the process exits are lost unless the process calls drain() first (canary-dns does, for
    a few seconds, on a clean stop; a hard kill loses them). With threaded=False (tests) no thread starts and
    drain() records the queue in the calling thread.
    """

    # "restart": the state says running but the worker thread is gone (it died before its exit could say so).
    TRANSITIONS = {("stopped", "start"): "running", ("running", "restart"): "running", ("running", "exit"): "stopped"}

    def __init__(self, size=QUEUE_SIZE, threaded=True, coalesce=COALESCE):
        self.queue = queue.Queue(maxsize=size)
        self.threaded = threaded
        self.coalesce = coalesce
        self._submitted = OrderedDict()  # key -> monotonic time of its last submit; at most COALESCE_KEYS.
        self.state = "stopped"  # Changed only by _move, through TRANSITIONS.
        self.dropped = 0  # Every hit dropped since start.
        self._unlogged = 0
        self._drop_warned_at = float("-inf")  # Monotonic time of the last drop warning; -inf: none yet.
        self._lock = threading.Lock()
        self._thread = None

    def submit(self, job, key=None):
        if self.threaded and not self._alive():
            self._start()
        if key is not None and self._just_submitted(key):
            return
        try:
            self.queue.put_nowait(job)
        except queue.Full:
            self._drop()

    def drain(self, timeout=None):
        """Record every queued hit now, in the calling thread, then wait for the hit the worker is recording.

        With a timeout, no hit starts after that many seconds (one already running is not interrupted) and the
        wait stops there. Returns how many hits are left unrecorded: queued, or still running on the worker.
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while deadline is None or time.monotonic() < deadline:
            try:
                job = self.queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._run(job)
            finally:
                self.queue.task_done()
        with self.queue.all_tasks_done:
            while self.queue.unfinished_tasks:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    break
                self.queue.all_tasks_done.wait(remaining)
            return self.queue.unfinished_tasks

    def _just_submitted(self, key):
        """Whether `key` was submitted under `coalesce` seconds ago; if not, it is remembered as submitted now."""
        now = time.monotonic()
        with self._lock:
            last = self._submitted.get(key)
            if last is not None and now - last < self.coalesce:
                return True
            self._submitted[key] = now
            self._submitted.move_to_end(key)
            if len(self._submitted) > COALESCE_KEYS:
                self._submitted.popitem(last=False)
        return False

    def _alive(self):
        return self.state == "running" and self._thread is not None and self._thread.is_alive()

    def _start(self):
        with self._lock:
            if not self._alive():  # Stopped, or a worker that died before it could say so.
                self._thread = threading.Thread(target=self._loop, name="canary-recorder", daemon=True)
                self._move("start" if self.state == "stopped" else "restart")
                self._thread.start()

    def _move(self, event):
        """The one place the state changes; the caller holds the lock. ValueError for a move not in TRANSITIONS."""
        try:
            self.state = self.TRANSITIONS[(self.state, event)]
        except KeyError:
            raise ValueError(f"recorder cannot {event} while {self.state}") from None

    def _loop(self):
        try:
            while True:
                job = self.queue.get()
                try:
                    self._run(job)
                finally:
                    self.queue.task_done()
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._move("exit")

    def _run(self, job):
        # The worker's connection lives outside any request, so it is checked as a request would check it. Not in
        # threaded=False mode: there the caller (a test) owns the connection and its transaction.
        try:
            if self.threaded:
                close_old_connections()
            job()
        except Exception as error:  # Never log the job: it carries the hit's request data.
            log.error("Recording a canary hit failed: %s", type(error).__name__)
        finally:
            if self.threaded:
                try:
                    close_old_connections()
                except Exception as error:
                    log.error("Closing the canary recorder's connection failed: %s", type(error).__name__)

    def _drop(self):
        now = time.monotonic()
        with self._lock:
            self.dropped += 1
            self._unlogged += 1
            if now - self._drop_warned_at < DROP_LOG_EVERY:
                return
            self._drop_warned_at, count, self._unlogged = now, self._unlogged, 0
        log.warning("Dropped %d canary hits: the recording queue is full", count)


recorder = Recorder()


class _RecordingResponse(HttpResponse):
    """Hands its job to the recorder once, after the server has finished with the response."""
    job = None
    key = None  # (ident, outcome, source) of an AI-agent hit, which the recorder coalesces by.

    def close(self):
        super().close()
        job, self.job = self.job, None
        if job is not None:
            recorder.submit(job, self.key)


def _cut(value):
    return value[:TEXT_MAX]


def _referer(value):
    """Scheme, host and path only: the query, the fragment and any user:password are dropped."""
    if not value:
        return ""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    return _cut(urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", "")))


def url_detail(request, rest):
    """What a URL hit keeps: the method, the path after the ident, query names, user agent, referer, 3 headers."""
    names = [name[:QUERY_NAME_MAX] for name, _ in parse_qsl(request.META.get("QUERY_STRING", ""),
                                                            keep_blank_values=True)]
    return {"method": request.method, "path": _cut(f"/{rest}" if rest else ""),
            "query_names": list(dict.fromkeys(names))[:QUERY_NAMES],
            "user_agent": _cut(request.headers.get("User-Agent", "")),
            "referer": _referer(request.headers.get("Referer", "")),
            "headers": {name: _cut(request.headers[name]) for name in HEADERS if name in request.headers}}


def _source(request):
    """The socket peer, or, when the peer is a trusted proxy (the bundled Caddy or tunnel), the right-most address of
    X-Forwarded-For: the one that proxy appended. Anything left of it was sent by the client and stays evidence only."""
    try:
        peer = str(ip_address(request.META.get("REMOTE_ADDR", "")))
    except ValueError:
        return None
    if peer in config.trusted_proxies():
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[-1].strip()
        try:
            return str(ip_address(forwarded))
        except ValueError:
            return peer
    return peer


client_address = _source  # The same rule for the sign-in throttle (throttle.py).


@csrf_exempt
def hit(request, ident, rest=""):
    selftest = reachability.answer(ident) if request.method == "GET" else None
    if selftest:  # The reachability self-test's signed nonce: answered, never recorded.
        response = HttpResponse(selftest, content_type="text/plain; charset=utf-8")
        response["Cache-Control"] = "no-store"
        return response
    key = ident[:64]
    if "\x00" in key:  # PostgreSQL refuses NUL in text; no ident has one.
        key = ""
    row = CanaryToken.objects.filter(ident=key, kind__in=canaries.VIA["url"]).values_list("kind", "response").first()
    # A file token that calls home through this path (a document's picture, a page's script) gets an image.
    response_kind = None if row is None else "gif" if row[0] != "url" else row[1]
    if request.method not in METHODS:
        response = HttpResponseNotAllowed(METHODS)
    else:
        body, status, content_type = ((GIF, 200, "image/gif") if response_kind == "gif"
                                      else (NOT_FOUND, 404, "text/html; charset=utf-8"))
        response = _RecordingResponse(b"" if request.method == "HEAD" else body, status=status,
                                      content_type=content_type)
        response["Content-Length"] = str(len(body))
        source = _source(request)
        if source is not None and response_kind is not None:  # A URL token, active or not: record() decides.
            response.job = partial(canaries.record, key, "url", source, url_detail(request, rest))
    response["Cache-Control"] = "no-store"
    return response


def _not_found():
    response = HttpResponse(NOT_FOUND, status=404, content_type="text/html; charset=utf-8")
    response["Cache-Control"] = "no-store"
    return response


def _ingested(body):
    """(event id, time, source, detail, Windows event id or None) of an ingest body; ValueError if it is not one."""
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    event_id, user, code = data.get("event_id"), data.get("user", ""), data.get("event")
    if not isinstance(event_id, str) or not 1 <= len(event_id) <= canaries.EVENT_ID_MAX or "\x00" in event_id:
        raise ValueError("event_id")
    if not isinstance(user, str) or (code is not None and (isinstance(code, bool) or not isinstance(code, int))):
        raise ValueError("user or event")
    try:
        when = cloud.instant(data.get("time"))
    except cloud.Failure:
        raise ValueError("time") from None
    detail = {"event": code, "user": _cut(user).replace("\x00", ""), "event_id": _cut(event_id)}
    return event_id, when, cloud.source(data.get("source")), detail, code


def _signed(request, ident, kinds):
    """(ident as looked up, token, body) of a signed event for a token of `kinds`, or (None, None, None) when it is
    not one: an unknown ident, a wrong or stale signature, an oversized body. Every case costs one lookup and one
    HMAC, so none tells whether the token exists."""
    key = ident[:64]
    if "\x00" in key:
        key = ""
    try:
        oversized = int(request.META.get("CONTENT_LENGTH") or 0) > EVENT_BODY_MAX
    except ValueError:
        oversized = True
    body = b"" if oversized else request.body
    token = CanaryToken.objects.filter(ident=key, kind__in=kinds).only("kind", "lure").first()
    secret = token.lure.get("key") if token is not None else None
    signed = webhook.verify(secret or NO_KEY, request.headers.get("X-DF-Timestamp"), body,
                            request.headers.get("X-DF-Signature", ""), time.time())
    if not secret or not signed or oversized:
        return None, None, None
    return key, token, body


@csrf_exempt
def event(request, ident):
    """The tripwire ingest route: see the module docstring."""
    if request.method != "POST":
        return HttpResponseNotAllowed(("POST",))
    key, token, body = _signed(request, ident, tripwires.LOG_KINDS)
    if token is None:
        return _not_found()
    try:
        event_id, when, source, detail, code = _ingested(body)
    except ValueError:  # Signed, so the forwarder is ours: tell it the event is not one, and nothing about why.
        return HttpResponse(status=400)
    detail["reported_by"] = _source(request) or ""
    outcome = tripwires.TICKET_REQUESTED if token.kind == "ad_user" and code == TICKET_EVENT else None
    # A disabled token and an event id already counted record nothing; the forwarder is told 204 all the same.
    canaries.record(key, token.kind, source, detail, at=min(when, timezone.now()), event_id=event_id, outcome=outcome)
    return HttpResponse(status=204)


# What a web app trap's SDK reports, and the outcome each is.
WEB_SIGNALS = {"route": tripwires.ROUTE_HIT, "cookie": tripwires.COOKIE_TAMPERED, "field": tripwires.FIELD_FILLED}


def _web_event(body):
    """(event id, time, source, detail, outcome) of a web app trap's event; ValueError if it is not one. The SDK
    sends `{event_id, time, signal, source, method, path, user_agent}` and, of a tampered cookie, the `value` it
    came back with. Never a body, a cookie other than the honey one, or a query."""
    data = json.loads(body)
    if not isinstance(data, dict) or data.get("signal") not in WEB_SIGNALS:
        raise ValueError("signal")
    event_id = data.get("event_id")
    if not isinstance(event_id, str) or not 1 <= len(event_id) <= canaries.EVENT_ID_MAX or "\x00" in event_id:
        raise ValueError("event_id")
    texts = {name: data.get(name, "") for name in ("method", "path", "user_agent", "value")}
    if not all(isinstance(value, str) for value in texts.values()):
        raise ValueError("text")
    try:
        when = cloud.instant(data.get("time"))
    except cloud.Failure:
        raise ValueError("time") from None
    detail = {"signal": data["signal"], "method": _cut(texts["method"])[:16], "path": _cut(texts["path"]).split("?")[0],
              "user_agent": _cut(texts["user_agent"]), "value": _cut(texts["value"])[:80],
              "event_id": _cut(event_id)}
    return event_id, when, cloud.source(data.get("source")), detail, WEB_SIGNALS[data["signal"]]


@csrf_exempt
def web(request, ident):
    """A web app trap's ingest route, POST /w/<ident>/event: signed as /t/ is, answered as it is."""
    if request.method != "POST":
        return HttpResponseNotAllowed(("POST",))
    key, token, body = _signed(request, ident, tripwires.WEB_KINDS)
    if token is None:
        return _not_found()
    try:
        event_id, when, source, detail, outcome = _web_event(body)
    except ValueError:
        return HttpResponse(status=400)
    detail = {name: value for name, value in detail.items() if value}
    detail["reported_by"] = _source(request) or ""
    canaries.record(key, token.kind, source, detail, at=min(when, timezone.now()), event_id=event_id, outcome=outcome)
    return HttpResponse(status=204)


def _lure(ident, kind):
    """(ident as looked up, stored lure) of the active `kind` token `ident`, or (key, None): one indexed lookup.
    A lure that is not of the kind's shape (aitraps.sound) is no lure, so its token answers as an unknown one."""
    key = ident[:64]
    if "\x00" in key:
        key = ""
    row = CanaryToken.objects.filter(ident=key, kind=kind).values_list("state", "lure").first()
    return key, row[1] if row is not None and row[0] == "active" and aitraps.sound(kind, row[1]) else None


def _capped(request):
    """The request body, or None when it is longer than aitraps.BODY_MAX or cannot be read."""
    try:
        if int(request.META.get("CONTENT_LENGTH") or 0) > aitraps.BODY_MAX:
            return None
        return request.body
    except (ValueError, RequestDataTooBig, UnreadablePostError):
        return None


def _caller(request):
    """What every AI-agent hit keeps of the request besides its own evidence."""
    return {"user_agent": _cut(request.headers.get("User-Agent", "")),
            "headers": {name: _cut(request.headers[name]) for name in HEADERS if name in request.headers}}


def _answer(request, key, kind, outcome, detail, body, status=200, content_type="application/json", preview=None):
    """A response that queues the hit (when there is an outcome and a peer address) once it has been sent."""
    if not isinstance(body, bytes):
        body = b"" if body is None else json.dumps(body).encode()
    response = _RecordingResponse(b"" if request.method == "HEAD" else body, status=status,
                                  content_type=content_type)
    response["Content-Length"] = str(len(body))
    response["Cache-Control"] = "no-store"
    source = _source(request)
    if outcome is not None and source is not None:
        response.job = partial(canaries.record, key, kind, source, {**detail, **_caller(request)},
                               preview=preview, outcome=outcome)
        response.key = (key, outcome, source)  # Another caller is another hit (OPS-091).
    return response


@csrf_exempt
def mcp(request, ident):
    """The decoy MCP server of an `mcp_server` token: aitraps.mcp reads the message and says what it was."""
    key, lure = _lure(ident, "mcp_server")
    if lure is None:
        return _not_found()
    if request.method != "POST":  # No stream to open and no session to end: as the specification has it.
        response = HttpResponseNotAllowed(("POST",))
        response["Cache-Control"] = "no-store"
        return response
    status, answer, outcome, detail = aitraps.mcp(_capped(request), lure["tools"],
                                                  request.headers.get("MCP-Protocol-Version"))
    return _answer(request, key, "mcp_server", outcome, detail, answer, status)


@csrf_exempt
def llm(request, ident, rest=""):
    """The endpoint a honey LLM key is planted with: every request under it is a hit and gets a 401 in the shape
    of the API the path belongs to. Of the body (read up to aitraps.BODY_MAX bytes) the hit keeps what
    aitraps.llm_request names: the model asked for and counts, never a message. A presented key is only compared
    with the bait key (aitraps.key_state): the hit keeps `matched`, `other` or `absent`, never the key."""
    key, lure = _lure(ident, "llm_key")
    if lure is None:
        return _not_found()
    scheme, _, bearer = request.headers.get("Authorization", "").partition(" ")
    presented = [bearer.strip() if scheme.lower() == "bearer" else "", request.headers.get("x-api-key", ""),
                 request.headers.get("api-key", "")]
    detail = {"method": aitraps.verb(request.method),
              "path": aitraps.clean(f"/{rest}" if rest else "", aitraps.PATH_MAX),
              "key": aitraps.key_state(presented, lure["key"]), **aitraps.llm_request(_capped(request))}
    return _answer(request, key, "llm_key", tripwires.LLM_KEY_USED, detail,
                   aitraps.LLM_ERRORS[aitraps.llm_family(rest or "")], 401)


@csrf_exempt
def document(request, ident, rest=""):
    """The call-home URL of a canary document: whatever fetched it read the document and did as it said. The hit
    keeps who the user agent says was reading (canaries.reader_class)."""
    key, lure = _lure(ident, "ai_doc")
    if lure is None:
        return _not_found()
    agent = request.headers.get("User-Agent", "")
    detail = {"method": aitraps.verb(request.method),
              "path": aitraps.clean(f"/{rest}" if rest else "", aitraps.PATH_MAX),
              "form": lure["form"], "reader": canaries.reader_class(agent)}
    return _answer(request, key, "ai_doc", tripwires.CANARY_FOLLOWED, detail, aitraps.DOC_ANSWER,
                   content_type="text/plain; charset=utf-8", preview=canaries.preview_service(agent) or "")


@csrf_exempt
def agent(request, ident, rest=""):
    """A decoy agent card and the endpoint it names. Reading the card (GET or HEAD on aitraps.CARD_PATHS) is one
    kind of hit; a POST anywhere under the ident is a task sent to the agent, answered with a fixed error, and of
    its body only the JSON-RPC method name, a skill's name and the count and size of the message's parts are kept. Any other request is answered as an unknown URL, and so is
    a read of the card while no base URL is configured: the card would have to name its endpoint from the
    request's Host header, which the caller chooses."""
    key, lure = _lure(ident, "agent_card")
    if lure is None:
        return _not_found()
    path = aitraps.clean(f"/{rest}" if rest else "", aitraps.PATH_MAX)
    if request.method == "POST":
        answer, detail = aitraps.task(_capped(request))
        return _answer(request, key, "agent_card", tripwires.TASK_SENT, {"path": path, **detail}, answer)
    base = canaries.base_url(CanaryToken.objects.filter(ident=key).values_list("site__client", flat=True).first())
    if base and request.method in METHODS and rest in aitraps.CARD_PATHS:
        return _answer(request, key, "agent_card", tripwires.CARD_READ, {"path": path},
                       aitraps.agent_card(key, base))
    return _not_found()


KUBE_VERSION = {"major": "1", "minor": "30", "gitVersion": "v1.30.6", "gitCommit": "", "gitTreeState": "clean",
                "buildDate": "2026-10-22T20:11:04Z", "goVersion": "go1.22.8", "compiler": "gc",
                "platform": "linux/amd64"}


def _kube_status(code, reason, message):
    return {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message,
            "reason": reason, "code": code}


@csrf_exempt
def kube(request, ident, rest=""):
    """The decoy Kubernetes API a kubeconfig token points at. Every request is a hit: with the bait token it is the
    token used (`kube-key-used`), without it a probe (`kube-probed`). It answers as an API server does to an account
    that may do nothing: the version and the discovery documents, and 403 for every resource; without the token,
    401. The hit keeps the method, the path and whether the token matched, never a presented token."""
    key, lure = _lure(ident, "kubeconfig")
    if lure is None:
        return _not_found()
    scheme, _, bearer = request.headers.get("Authorization", "").partition(" ")
    state = aitraps.key_state([bearer.strip() if scheme.lower() == "bearer" else ""], lure["token"])
    path = "/" + (rest or "").strip("/")
    detail = {"method": aitraps.verb(request.method), "path": aitraps.clean(path, aitraps.PATH_MAX), "token": state}
    outcome = tripwires.KUBE_USED if state == "matched" else tripwires.KUBE_PROBED
    if path in ("/version", "/version/"):
        return _answer(request, key, "kubeconfig", outcome, detail, KUBE_VERSION)
    if state != "matched":
        return _answer(request, key, "kubeconfig", outcome, detail, _kube_status(401, "Unauthorized", "Unauthorized"), 401)
    if path == "/api":
        return _answer(request, key, "kubeconfig", outcome, detail, {"kind": "APIVersions", "versions": ["v1"],
                       "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": "10.0.0.1:6443"}]})
    if path == "/apis":
        return _answer(request, key, "kubeconfig", outcome, detail, {"kind": "APIGroupList", "apiVersion": "v1", "groups": []})
    parts = [p for p in path.split("/") if p]
    resource = parts[-1] if parts else "resources"
    message = (f'{resource} is forbidden: User "system:serviceaccount:default:deploy-bot" cannot '
               f'{"list" if request.method == "GET" else "create"} resource "{resource}" in API group "" '
               'in the namespace "default"')
    return _answer(request, key, "kubeconfig", outcome, detail, _kube_status(403, "Forbidden", aitraps.clean(message, 400)), 403)
