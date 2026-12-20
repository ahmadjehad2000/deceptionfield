"""deceptionfield-web: decoy routes, a honey cookie and a honey form field inside a Python web application.

A Deceptionfield web app trap (token kind `web_trap`) gives the settings: the URL to report to, the key to sign
with, the decoy routes, the honey cookie and the honey field. This package uses them three ways:

- A request for a decoy route (`/.env`, `/.git/config`, ...) is answered `404 Not Found` without reaching the
  application, and reported. The application has no such route, so nothing real is in the way.
- The honey cookie (`is_admin=false`, say) is set on HTML responses. A request that brings it back changed was
  edited by hand: reported, and passed on, since the application never reads the cookie.
- The honey field is a form field nobody sees (add it with `field_html()` or sdk/js/deceptionfield-web.js). A
  URL-encoded form sent with it filled in came from a bot: reported, and passed on.

A report holds the method, the path (no query), the user agent, the client's address and, of a changed cookie,
the value it came back with: never a body, another cookie or a header. Reports are signed (HMAC-SHA256 with the
trap's key, as Deceptionfield's webhooks are), sent from a background thread, and folded: one report per address,
kind and path a minute. Nothing here can fail a request; a report that cannot be sent is dropped.

No dependency beyond the standard library. Middleware for WSGI (`WSGIMiddleware`), ASGI (`ASGIMiddleware`) and
Django (`DjangoMiddleware`).
"""
import hashlib
import hmac
import html
import io
import json
import os
import queue
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qsl

__version__ = "0.2.4rc1"
__all__ = ["Trap", "WSGIMiddleware", "ASGIMiddleware", "DjangoMiddleware"]

FORM_MAX = 65536  # Bytes of a URL-encoded form the middleware reads to look for the honey field.
FOLD_SECONDS = 60
QUEUE_MAX = 1000
NOT_FOUND = b"Not Found\n"


class Trap:
    """A web app trap's settings, and its reporter."""

    def __init__(self, url, key, routes=(), cookie=None, field=None, trust_forwarded=False, send=None):
        """`cookie` is "name=value"; `trust_forwarded` takes the client's address from X-Forwarded-For (only
        behind a proxy that sets it); `send(url, headers, body)` replaces the HTTP POST (tests)."""
        self.url, self.key = url, key.encode() if isinstance(key, str) else key
        self.routes = tuple(route for route in routes if route.startswith("/"))
        self.cookie = tuple(cookie.split("=", 1)) if cookie and "=" in cookie else None
        self.field = field or None
        self.trust_forwarded = trust_forwarded
        self._send = send or _post
        self._folded = {}
        self._lock = threading.Lock()
        self._queue = queue.Queue(QUEUE_MAX)
        self._worker = None

    @classmethod
    def from_env(cls, environ=None, **options):
        """The trap the DF_WEB_TRAP_* variables describe (the trap's `plant` text), or None without URL and key."""
        env = os.environ if environ is None else environ
        if not env.get("DF_WEB_TRAP_URL") or not env.get("DF_WEB_TRAP_KEY"):
            return None
        routes = [route.strip() for route in env.get("DF_WEB_TRAP_ROUTES", "").split(",") if route.strip()]
        return cls(env["DF_WEB_TRAP_URL"], env["DF_WEB_TRAP_KEY"], routes, env.get("DF_WEB_TRAP_COOKIE"),
                   env.get("DF_WEB_TRAP_FIELD"), **options)

    # What a request did.

    def route(self, path):
        """Whether `path` is a decoy route: equal to one, or below one that ends in a slash."""
        return any(path == route or (route.endswith("/") and path.startswith(route)) for route in self.routes)

    def cookie_value(self, header):
        """The honey cookie's value in a Cookie header, or None when it is not there."""
        if not self.cookie or not header:
            return None
        jar = SimpleCookie()
        try:
            jar.load(header)
        except CookieError:
            return None
        return jar[self.cookie[0]].value if self.cookie[0] in jar else None

    def tampered(self, value):
        return value is not None and self.cookie is not None and value != self.cookie[1]

    def set_cookie(self):
        """The Set-Cookie value that plants the honey cookie."""
        return f"{self.cookie[0]}={self.cookie[1]}; Path=/; SameSite=Lax"

    def filled(self, form):
        """Whether a parsed form (a mapping or pairs) has the honey field filled in."""
        pairs = form.items() if hasattr(form, "items") else form
        return bool(self.field) and any(name == self.field and str(value).strip() for name, value in pairs)

    def field_html(self):
        """The honey field, for a server-rendered form: hidden from people and from screen readers, never from a
        bot that fills in every input."""
        if not self.field:
            return ""
        name = html.escape(self.field, quote=True)
        return (f'<div aria-hidden="true" style="position:absolute;left:-10000px;width:1px;height:1px;'
                f'overflow:hidden"><input type="text" name="{name}" tabindex="-1" autocomplete="off"></div>')

    def client(self, remote, forwarded=""):
        if self.trust_forwarded and forwarded:
            return forwarded.split(",")[0].strip()
        return remote or ""

    # Reporting.

    def report(self, signal, method, path, source, user_agent, value=""):
        """Queue a report of `signal` (route, cookie or field); False when it was folded or the queue is full."""
        path = path.split("?")[0][:256]
        now = time.monotonic()
        with self._lock:
            fold = (source, signal, path)
            if now - self._folded.get(fold, -FOLD_SECONDS) < FOLD_SECONDS:
                return False
            if len(self._folded) > 4096:
                self._folded.clear()
            self._folded[fold] = now
            if self._worker is None:
                self._worker = threading.Thread(target=self._run, name="deceptionfield-web", daemon=True)
                self._worker.start()
        event = {"event_id": str(uuid.uuid4()), "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                 "signal": signal, "source": source, "method": method[:16], "path": path,
                 "user_agent": (user_agent or "")[:256], "value": (value or "")[:80]}
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            return False
        return True

    def signed(self, event):
        """(headers, body) of an event, signed as Deceptionfield verifies it."""
        body = json.dumps(event, separators=(",", ":")).encode()
        stamp = str(int(time.time()))
        signature = "v1=" + hmac.new(self.key, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        return {"Content-Type": "application/json", "X-DF-Timestamp": stamp, "X-DF-Signature": signature}, body

    def flush(self, timeout=5.0):
        """Wait until every queued report was sent or dropped (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.01)

    def _run(self):
        while True:
            event = self._queue.get()
            try:
                headers, body = self.signed(event)
                self._send(self.url, headers, body)
            except Exception:  # A report never takes the application down.
                pass
            finally:
                self._queue.task_done()

    # One request, whatever the framework.

    def inspect(self, method, path, cookie_header, source, user_agent):
        """Report what the request's line and cookie show; True when it is for a decoy route (answer 404)."""
        if self.route(path):
            self.report("route", method, path, source, user_agent)
            return True
        value = self.cookie_value(cookie_header)
        if self.tampered(value):
            self.report("cookie", method, path, source, user_agent, value)
        return False

    def wants_form(self, method, content_type, length):
        return (bool(self.field) and method == "POST" and 0 < length <= FORM_MAX
                and content_type.split(";")[0].strip().lower() == "application/x-www-form-urlencoded")

    def plants(self, cookie_header, content_type):
        """Whether to set the honey cookie on a response: HTML, to a client that does not hold it."""
        return (self.cookie is not None and content_type.split(";")[0].strip().lower() == "text/html"
                and self.cookie_value(cookie_header) is None)


def _post(url, headers, body):
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310 - the trap's own manager URL
        response.read()


def _length(value):
    try:
        return int(value or 0)
    except ValueError:
        return 0


class WSGIMiddleware:
    """Wrap a WSGI application: `app = WSGIMiddleware(app)` (settings from the environment) or with a Trap."""

    def __init__(self, app, trap=None):
        self.app, self.trap = app, trap if trap is not None else Trap.from_env()

    def __call__(self, environ, start_response):
        trap = self.trap
        if trap is None:
            return self.app(environ, start_response)
        method, path = environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "") or "/"
        source = trap.client(environ.get("REMOTE_ADDR", ""), environ.get("HTTP_X_FORWARDED_FOR", ""))
        agent, cookies = environ.get("HTTP_USER_AGENT", ""), environ.get("HTTP_COOKIE", "")
        if trap.inspect(method, path, cookies, source, agent):
            start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8"),
                                              ("Content-Length", str(len(NOT_FOUND)))])
            return [NOT_FOUND]
        length = _length(environ.get("CONTENT_LENGTH"))
        if trap.wants_form(method, environ.get("CONTENT_TYPE", ""), length):
            body = environ["wsgi.input"].read(length)
            environ["wsgi.input"] = io.BytesIO(body)
            if trap.filled(parse_qsl(body.decode("latin-1"), keep_blank_values=True)):
                trap.report("field", method, path, source, agent)

        def start(status, headers, exc_info=None):
            kind = next((value for name, value in headers if name.lower() == "content-type"), "")
            if trap.plants(cookies, kind):
                headers = [*headers, ("Set-Cookie", trap.set_cookie())]
            return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

        return self.app(environ, start)


class ASGIMiddleware:
    """Wrap an ASGI application (Starlette, FastAPI, Quart...): `app = ASGIMiddleware(app)`."""

    def __init__(self, app, trap=None):
        self.app, self.trap = app, trap if trap is not None else Trap.from_env()

    async def __call__(self, scope, receive, send):
        trap = self.trap
        if trap is None or scope.get("type") != "http":
            return await self.app(scope, receive, send)
        headers = {name.decode("latin-1").lower(): value.decode("latin-1") for name, value in scope.get("headers", [])}
        method, path = scope.get("method", "GET"), scope.get("path", "/")
        source = trap.client((scope.get("client") or ("",))[0], headers.get("x-forwarded-for", ""))
        agent, cookies = headers.get("user-agent", ""), headers.get("cookie", "")
        if trap.inspect(method, path, cookies, source, agent):
            await send({"type": "http.response.start", "status": 404,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                    (b"content-length", str(len(NOT_FOUND)).encode())]})
            await send({"type": "http.response.body", "body": NOT_FOUND})
            return
        if trap.wants_form(method, headers.get("content-type", ""), _length(headers.get("content-length"))):
            messages, more = [], True
            while more:
                message = await receive()
                messages.append(message)
                more = message.get("type") == "http.request" and message.get("more_body", False)
            body = b"".join(m.get("body", b"") for m in messages if m.get("type") == "http.request")
            if trap.filled(parse_qsl(body[:FORM_MAX].decode("latin-1"), keep_blank_values=True)):
                trap.report("field", method, path, source, agent)
            original = receive

            async def receive():
                return messages.pop(0) if messages else await original()

        async def sending(message):
            if message.get("type") == "http.response.start":
                kind = next((v.decode("latin-1") for n, v in message.get("headers", []) if n.lower() == b"content-type"), "")
                if trap.plants(cookies, kind):
                    message = {**message, "headers": [*message.get("headers", []),
                                                      (b"set-cookie", trap.set_cookie().encode())]}
            await send(message)

        return await self.app(scope, receive, sending)


class DjangoMiddleware:
    """Django middleware: add "deceptionfield_web.DjangoMiddleware" first in MIDDLEWARE. Settings come from the
    DF_WEB_TRAP_* variables, or from a `DF_WEB_TRAP` setting holding the same names."""

    def __init__(self, get_response, trap=None):
        self.get_response = get_response
        if trap is None:
            from django.conf import settings
            configured = getattr(settings, "DF_WEB_TRAP", None)
            trap = Trap.from_env(configured) if configured else Trap.from_env()
        self.trap = trap

    def __call__(self, request):
        trap = self.trap
        if trap is None:
            return self.get_response(request)
        meta = request.META
        method, path = request.method, request.path_info or "/"
        source = trap.client(meta.get("REMOTE_ADDR", ""), meta.get("HTTP_X_FORWARDED_FOR", ""))
        agent, cookies = meta.get("HTTP_USER_AGENT", ""), meta.get("HTTP_COOKIE", "")
        if trap.inspect(method, path, cookies, source, agent):
            from django.http import HttpResponseNotFound
            return HttpResponseNotFound(NOT_FOUND, content_type="text/plain; charset=utf-8")
        # Django parses URL-encoded and multipart forms itself, within its own limits, and keeps the result.
        if trap.field and method == "POST" and request.content_type in ("application/x-www-form-urlencoded",
                                                                          "multipart/form-data"):
            if trap.filled(request.POST.items()):
                trap.report("field", method, path, source, agent)
        response = self.get_response(request)
        if trap.plants(cookies, response.get("Content-Type", "")):
            response.set_cookie(trap.cookie[0], trap.cookie[1], path="/", samesite="Lax")
        return response
