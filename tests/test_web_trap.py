"""A web app trap (token kind web_trap) end to end: the deceptionfield-web SDK (sdk/python) inside a WSGI, an ASGI
and a Django application answers decoy routes, plants the honey cookie, notices it changed and a honey field
filled in, and reports each signed; the manager's /w/<ident>/event verifies, records and raises the rules."""
import asyncio
import io
import json
import sys
from pathlib import Path
from wsgiref.util import setup_testing_defaults

import pytest
from django.test import Client as HttpClient
from django.test import RequestFactory

from deceptionfield import canaries, canaryhttp, tenancy
from deceptionfield.models import CanaryToken, Finding, Observation, Site

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))
import deceptionfield_web  # noqa: E402

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
BASE = "https://canary.example.net"


@pytest.fixture
def token(db, monkeypatch, settings):
    monkeypatch.setattr(canaryhttp, "recorder", canaryhttp.Recorder(threaded=False, coalesce=0))
    settings.CANARY_BASE_URL = BASE
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    assert Site.objects.filter(pk="a1").exists()
    return canaries.create(SYSTEM, "a", "a1", "web_trap", "Customer portal")


def settings_of(token):
    shown = canaries.lure(token, BASE)
    env = dict(line.split("=", 1) for line in shown["plant"].splitlines())
    return shown, env


class Outbox:
    """Collects what the SDK sends, then delivers it to the manager from the test's own thread and transaction."""

    def __init__(self):
        self.sent = []

    def __call__(self, url, headers, body):
        self.sent.append((url, headers, body))

    def deliver(self, trap):
        trap.flush()
        answers = []
        for url, headers, body in self.sent:
            answers.append(HttpClient().post(url.removeprefix(BASE), body, content_type="application/json",
                                             HTTP_X_DF_TIMESTAMP=headers["X-DF-Timestamp"],
                                             HTTP_X_DF_SIGNATURE=headers["X-DF-Signature"]).status_code)
        self.sent.clear()
        return answers


def wsgi(app, path, method="GET", cookie=None, form=None, accept_html=True):
    environ = {"PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": "198.51.100.23",
               "HTTP_USER_AGENT": "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/133.0"}
    if cookie:
        environ["HTTP_COOKIE"] = cookie
    if form is not None:
        body = form.encode()
        environ.update(CONTENT_TYPE="application/x-www-form-urlencoded", CONTENT_LENGTH=str(len(body)),
                       **{"wsgi.input": io.BytesIO(body)})
    setup_testing_defaults(environ)
    seen = {}

    def start_response(status, headers, exc_info=None):
        seen.update(status=status, headers=headers)

    body = b"".join(app(environ, start_response))
    return seen["status"], dict(seen["headers"]), seen["headers"], body


def test_the_trap_shows_its_sdk_settings(token):
    shown, env = settings_of(token)
    assert shown["ingest_url"] == f"{BASE}/w/{token.ident}/event" == canaries.trigger(token, BASE)
    assert env["DF_WEB_TRAP_URL"] == shown["ingest_url"] and env["DF_WEB_TRAP_KEY"] == token.lure["key"]
    assert env["DF_WEB_TRAP_ROUTES"].split(",")[:2] == ["/.env", "/.git/config"] and shown["routes"] == env["DF_WEB_TRAP_ROUTES"]
    assert all(isinstance(value, str) for value in shown.values())  # CanaryOut.lure is text only.
    assert env["DF_WEB_TRAP_COOKIE"] == f"{token.lure['cookie']}={token.lure['cookie_value']}"
    assert env["DF_WEB_TRAP_FIELD"] == token.lure["field"]


def test_a_wsgi_application_reports_each_signal_and_the_manager_raises_its_rule(token):
    _, env = settings_of(token)
    outbox = Outbox()
    trap = deceptionfield_web.Trap.from_env(env, send=outbox)
    calls = []

    def app(environ, start_response):
        calls.append(environ["PATH_INFO"])
        if environ["REQUEST_METHOD"] == "POST":
            assert environ["wsgi.input"].read().startswith(b"name=")  # The form is still there for the application.
        start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
        return [b"<p>portal</p>"]

    wrapped = deceptionfield_web.WSGIMiddleware(app, trap)
    name, value = token.lure["cookie"], token.lure["cookie_value"]
    status, _, _, body = wsgi(wrapped, "/.git/config")
    assert (status, body, calls) == ("404 Not Found", b"Not Found\n", [])
    status, headers, _, _ = wsgi(wrapped, "/")
    assert status == "200 OK" and headers["Set-Cookie"] == f"{name}={value}; Path=/; SameSite=Lax"
    _, headers, _, _ = wsgi(wrapped, "/", cookie=f"{name}={value}")
    assert "Set-Cookie" not in headers
    wsgi(wrapped, "/account", cookie=f"sid=1; {name}=admin")
    wsgi(wrapped, "/contact", "POST", form=f"name=x&{token.lure['field']}=http%3A%2F%2Fspam.example")
    wsgi(wrapped, "/contact", "POST", form=f"name=x&{token.lure['field']}=")  # Left empty, as a person leaves it.
    wsgi(wrapped, "/.git/config")  # Folded into the first.
    assert outbox.deliver(trap) == [204, 204, 204]
    rules = list(Finding.objects.order_by("pk").values_list("rule", flat=True))
    assert rules == ["web-decoy-route-hit", "web-honey-cookie-tampered", "web-honey-field-filled"]
    observations = Observation.objects.filter(provenance=canaries.PROVENANCE).order_by("observed", "pk")
    assert {o.peer for o in observations} == {"198.51.100.23"} and {o.listener for o in observations} == {"web-trap"}
    hits = {hit.detail["signal"]: hit.detail for hit in token.canaryhit_set.all()}
    assert hits["cookie"]["value"] == "admin" and hits["route"]["path"] == "/.git/config"
    assert "spam.example" not in json.dumps(list(token.canaryhit_set.values_list("detail", flat=True)))


def test_a_report_must_be_signed_fresh_and_counts_once(token):
    _, env = settings_of(token)
    outbox = Outbox()
    trap = deceptionfield_web.Trap.from_env(env, send=outbox)
    trap.report("route", "GET", "/.env", "203.0.113.9", "curl/8.5")
    trap.flush()
    (url, headers, body), = outbox.sent
    post = HttpClient().post
    path = url.removeprefix(BASE)
    forged = post(path, body, content_type="application/json", HTTP_X_DF_TIMESTAMP=headers["X-DF-Timestamp"],
                  HTTP_X_DF_SIGNATURE="v1=" + "0" * 64)
    unknown = post(path.replace(token.ident, "a" * 26), body, content_type="application/json",
                   HTTP_X_DF_TIMESTAMP=headers["X-DF-Timestamp"], HTTP_X_DF_SIGNATURE=headers["X-DF-Signature"])
    assert forged.status_code == unknown.status_code == 404 and forged.content == unknown.content
    for _ in range(2):  # Sent again (no 204 came back, say): the event id makes it count once.
        assert post(path, body, content_type="application/json", HTTP_X_DF_TIMESTAMP=headers["X-DF-Timestamp"],
                    HTTP_X_DF_SIGNATURE=headers["X-DF-Signature"]).status_code == 204
    assert CanaryToken.objects.get(pk=token.pk).hits == 1
    bad = trap.signed({"event_id": "x", "time": "now", "signal": "route"})
    assert post(path, bad[1], content_type="application/json", HTTP_X_DF_TIMESTAMP=bad[0]["X-DF-Timestamp"],
                HTTP_X_DF_SIGNATURE=bad[0]["X-DF-Signature"]).status_code == 400


def test_an_asgi_application(token):
    _, env = settings_of(token)
    outbox = Outbox()
    trap = deceptionfield_web.Trap.from_env(env, send=outbox)
    received = []

    async def app(scope, receive, send):
        body, more = b"", True
        while more:
            message = await receive()
            body += message.get("body", b"")
            more = message.get("more_body", False)
        received.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
        await send({"type": "http.response.body", "body": b"ok"})

    wrapped = deceptionfield_web.ASGIMiddleware(app, trap)

    async def call(path, method="GET", body=b"", headers=()):
        sent = []
        chunks = [{"type": "http.request", "body": body[:5], "more_body": True},
                  {"type": "http.request", "body": body[5:], "more_body": False}]

        async def receive():
            return chunks.pop(0) if chunks else {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": method, "path": path, "client": ("192.0.2.44", 50123),
                 "headers": [(b"content-length", str(len(body)).encode()), *headers]}
        await wrapped(scope, receive, send)
        return sent

    form = f"name=x&{token.lure['field']}=1".encode()
    sent = asyncio.run(call("/backup.zip"))
    assert sent[0]["status"] == 404 and received == []
    sent = asyncio.run(call("/signup", "POST", form, [(b"content-type", b"application/x-www-form-urlencoded")]))
    assert received == [form] and (b"set-cookie", trap.set_cookie().encode()) in sent[0]["headers"]
    assert outbox.deliver(trap) == [204, 204]
    assert sorted(Finding.objects.values_list("rule", flat=True)) == ["web-decoy-route-hit", "web-honey-field-filled"]


def test_a_django_application(token, settings):
    _, env = settings_of(token)
    outbox = Outbox()
    settings.DF_WEB_TRAP = env
    from django.http import HttpResponse
    middleware = deceptionfield_web.DjangoMiddleware(lambda request: HttpResponse("<p>ok</p>"))
    middleware.trap._send = outbox
    factory = RequestFactory(REMOTE_ADDR="10.9.8.7")
    assert middleware(factory.get("/wp-login.php")).status_code == 404
    response = middleware(factory.get("/"))
    assert response.cookies[token.lure["cookie"]].value == token.lure["cookie_value"]
    request = factory.post("/contact", {"name": "x", token.lure["field"]: "y"})
    assert middleware(request).status_code == 200
    assert outbox.deliver(middleware.trap) == [204, 204]


def test_without_settings_the_middleware_does_nothing():
    app = deceptionfield_web.WSGIMiddleware(lambda environ, start: start("200 OK", []) or [b"x"],
                                            deceptionfield_web.Trap.from_env({}))
    assert app.trap is None
    assert wsgi(app, "/.env")[3] == b"x"
    assert deceptionfield_web.Trap("u", "k", cookie="x=1", field='a"><script>').field_html().count("<script>") == 0
