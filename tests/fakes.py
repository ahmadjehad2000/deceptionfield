"""Local fakes for outbound destinations, stdlib only. Each binds 127.0.0.1 on a free high port."""
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import re
import socketserver
import ssl
import threading
from dataclasses import dataclass
from email import message_from_bytes
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.x509.oid import NameOID

DROP = object()  # A handler result: close the connection without answering.


@dataclass(frozen=True)
class Request:
    method: str
    path: str  # With the query string.
    headers: Message  # Case-insensitive, as received.
    body: bytes

    def json(self):
        return json.loads(self.body)


class FakeHttp:
    """An HTTP server answering routed requests; `.requests` records every request in order.

    A handler takes the Request and returns `(status, body)` (bytes, str, or JSON-able), `(status, body,
    headers)`, or DROP.
    A route for path `*` answers every unrouted request of its method; others get 404. Use as a context manager,
    or call `.close()`."""

    def __init__(self):
        self.requests = []
        self._routes = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                request = Request(self.command, self.path, self.headers, self.rfile.read(length))
                fake.requests.append(request)
                handler = (fake._routes.get((self.command, self.path.split("?", 1)[0]))
                           or fake._routes.get((self.command, "*")))
                result = handler(request) if handler else (404, b"")
                if result is DROP:
                    self.close_connection = True
                    return
                status, body, *extra = result
                if not isinstance(body, (bytes, str)):
                    body = json.dumps(body)
                body = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for name, value in (extra[0] if extra else {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _serve

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def route(self, method, path, handler):
        self._routes[method, path] = handler
        return self

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeAi(FakeHttp):
    """An AI provider of `kind` (openai or ollama): it answers every POST with `answer` (a JSON value,
    text sent as it is, or a function of the request's JSON body giving either) in that provider's envelope, reporting 11 tokens in and 7 out. `status` other than 200
    answers that status with an empty body. `.sent` is the JSON body of each request."""

    def __init__(self, kind, answer=None):
        super().__init__()
        self.kind, self.answer, self.status = kind, answer, 200
        self.route("POST", "*", self._answer)

    @property
    def sent(self):
        return [request.json() for request in self.requests]

    def _answer(self, request):
        if self.status != 200:
            return self.status, b""
        answer = self.answer(request.json()) if callable(self.answer) else self.answer
        text = answer if isinstance(answer, str) else json.dumps(answer)
        if self.kind == "openai":
            return 200, {"choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                      "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": 11, "completion_tokens": 7}}
        return 200, {"message": {"role": "assistant", "content": text}, "done": True, "done_reason": "stop",
                     "prompt_eval_count": 11, "eval_count": 7}


class FakePsa(FakeHttp):
    """A PSA (`connectwise`, `autotask` or `halopsa`) keeping tickets in memory, on the vendor's paths.

    `.url` is the profile `url` (and `.auth_url` Halo's token endpoint). `.tickets` maps an id (str) to
    `{"summary", "status", "notes"}`; `.seed(summary)` adds one. `.calls` counts each call by kind: `search`,
    `create` (tickets made), `note`, `close`, `reopen`, `token`, `read` (a probe), `refused` (a failed create).
    The search is loose (any ticket whose summary holds the text, any case), so the caller must check the prefix;
    as in SQL Server's LIKE, a `[` in the text opens a character class, so text holding one finds nothing.
    The Autotask fake refuses, as Autotask does (500 with `errors`), a ticket without `dueDateTime` and a note
    without `ticketID`.
    `fail_next_create` (a status) answers the next create with it, making nothing; `drop_after_create` makes the
    next ticket, then closes the connection without answering. `slow_create` (seconds) waits before creating.
    A status update to CLOSED counts as `close`, to REOPENED as `reopen`."""

    CLOSED = {"connectwise": "Closed", "autotask": 5, "halopsa": 9}
    REOPENED = {"connectwise": "Reopened", "autotask": 7, "halopsa": 2}
    BASE = {"connectwise": "/v4_6_release/apis/3.0", "autotask": "/ATServicesRest/V1.0", "halopsa": ""}

    def __init__(self, vendor):
        super().__init__()
        self.vendor, self.base = vendor, self.BASE[vendor]
        self.tickets, self.calls = {}, {}
        self.fail_next_create, self.drop_after_create, self.slow_create = None, False, 0
        self._lock, self._next = threading.Lock(), 100
        self.auth_url = self.url + "/auth/token"
        self.url += self.base
        for method in ("GET", "POST", "PATCH"):
            self.route(method, "*", self._answer)

    def count(self, kind):
        return self.calls.get(kind, 0)

    @property
    def creates(self):
        return self.count("create")

    @property
    def searches(self):
        return self.count("search")

    def seed(self, summary, id=None):
        with self._lock:
            self._next += 1
            key = str(id if id is not None else self._next)
            self.tickets[key] = {"summary": summary, "status": None, "notes": []}
        return key

    def _tick(self, kind):
        with self._lock:
            self.calls[kind] = self.calls.get(kind, 0) + 1

    def _find(self, text):
        if "[" in text:
            return []
        return [(key, t["summary"]) for key, t in sorted(self.tickets.items(), key=lambda item: int(item[0]))
                if text.lower() in t["summary"].lower()]

    def _make(self, summary):
        if self.slow_create:
            import time
            time.sleep(self.slow_create)
        if self.fail_next_create:
            status, self.fail_next_create = self.fail_next_create, None
            self._tick("refused")
            return (status, {"message": "refused"}), None
        key = self.seed(summary)
        self._tick("create")
        if self.drop_after_create:
            self.drop_after_create = False
            return DROP, key
        return None, key

    def _status(self, key, status):
        ticket = self.tickets.get(key)
        if ticket is None:
            return 404, {}
        ticket["status"] = status
        if status == self.CLOSED[self.vendor]:
            self._tick("close")
        elif status == self.REOPENED[self.vendor]:
            self._tick("reopen")
        return 200, {"id": int(key)}

    def _note(self, key, text):
        ticket = self.tickets.get(key)
        if ticket is None:
            return 404, {}
        ticket["notes"].append(text)
        self._tick("note")
        return 201, {"id": len(ticket["notes"])}

    def _answer(self, request):
        from urllib.parse import parse_qs, urlsplit
        parts = urlsplit(request.path)
        path, query = parts.path, parse_qs(parts.query)
        if self.vendor == "halopsa" and path == "/auth/token":
            self._tick("token")
            return 200, {"access_token": "halo-access-1", "token_type": "Bearer", "expires_in": 3600}
        if not path.startswith(self.base):
            return 404, {}
        path = path[len(self.base):]
        return getattr(self, "_" + self.vendor)(request, path, query)

    def _connectwise(self, request, path, query):
        if request.method == "GET" and path == "/service/tickets":
            if "conditions" not in query:
                self._tick("read")
                return 200, []
            self._tick("search")
            condition = query["conditions"][0]
            text = condition.split('"')[1].rstrip("%")
            return 200, [{"id": int(key), "summary": summary} for key, summary in self._find(text)]
        if request.method == "POST" and path == "/service/tickets":
            failed, key = self._make(request.json()["summary"])
            return failed or (201, {"id": int(key), "summary": request.json()["summary"]})
        if request.method == "POST" and path.endswith("/notes"):
            return self._note(path.split("/")[3], request.json()["text"])
        if request.method == "PATCH" and path.startswith("/service/tickets/"):
            (operation,) = request.json()
            return self._status(path.split("/")[3], operation["value"]["name"])
        return 404, {}

    def _autotask(self, request, path, query):
        if request.method == "POST" and path == "/Tickets/query":
            self._tick("search")
            (condition,) = request.json()["filter"]
            return 200, {"items": [{"id": int(key), "title": summary} for key, summary in
                                   self._find(condition["value"])], "pageDetails": {"count": 0}}
        if request.method == "GET" and path == "/Tickets/entityInformation":
            self._tick("read")
            return 200, {"info": {"name": "Ticket"}}
        if request.method == "POST" and path == "/Tickets":
            if "dueDateTime" not in request.json():
                return 500, {"errors": ["Missing Required Field: dueDateTime"]}
            failed, key = self._make(request.json()["title"])
            return failed or (200, {"itemId": int(key)})
        if request.method == "PATCH" and path == "/Tickets":
            update = request.json()
            return self._status(str(update["id"]), update["status"])
        if request.method == "POST" and path.endswith("/Notes"):
            if request.json().get("ticketID") != int(path.split("/")[2]):
                return 500, {"errors": ["Missing Required Field: ticketID"]}
            return self._note(path.split("/")[2], request.json()["description"])
        return 404, {}

    def _halopsa(self, request, path, query):
        if request.headers.get("Authorization") != "Bearer halo-access-1":
            return 401, {}
        if request.method == "GET" and path == "/api/Tickets":
            if "search_summary" not in query:
                self._tick("read")
                return 200, {"record_count": 0, "tickets": []}
            self._tick("search")
            found = self._find(query["search_summary"][0])
            return 200, {"record_count": len(found), "tickets": [{"id": int(k), "summary": s} for k, s in found]}
        if request.method == "POST" and path == "/api/Tickets":
            (ticket,) = request.json()
            if "id" in ticket:
                return self._status(str(ticket["id"]), ticket["status_id"])
            failed, key = self._make(ticket["summary"])
            return failed or (201, {"id": int(key), "summary": ticket["summary"]})
        if request.method == "POST" and path == "/api/Actions":
            (action,) = request.json()
            return self._note(str(action["ticket_id"]), action["note"])
        return 404, {}


def tls_pair(tmp_path):
    """A self-signed certificate for 127.0.0.1 and localhost: (cert path, key path). The cert is also the CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "fake-cert.pem", tmp_path / "fake-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


def _server_context(pair):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*pair)
    return context


class _Threaded(socketserver.ThreadingMixIn):
    daemon_threads = True
    allow_reuse_address = True


@dataclass
class Mail:
    sender: str
    recipients: list
    data: bytes

    @property
    def message(self):
        return message_from_bytes(self.data)


class SmtpSink:
    """An SMTP server: EHLO, STARTTLS (when `pair` is given), AUTH PLAIN, MAIL, RCPT, DATA, QUIT.

    `.commands` records each command verb in order (per connection, appended as received), `.logins` the
    (user, password) pairs, `.mails` each Mail. AUTH is offered only after STARTTLS."""

    def __init__(self, pair=None):
        self.commands, self.logins, self.mails = [], [], []
        context = _server_context(pair) if pair else None
        sink = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                tls = False
                self.wfile.write(b"220 fake ESMTP\r\n")
                mail = None
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    text = line.decode().rstrip("\r\n")
                    verb = text.split(" ", 1)[0].upper()
                    sink.commands.append(verb)
                    if verb in ("EHLO", "HELO"):
                        lines = ["fake"]
                        if context and not tls:
                            lines.append("STARTTLS")
                        if tls:
                            lines.append("AUTH PLAIN")
                        self._reply(250, lines)
                    elif verb == "STARTTLS" and context and not tls:
                        self.wfile.write(b"220 ready\r\n")
                        self.wfile.flush()
                        self.request = context.wrap_socket(self.request, server_side=True)
                        self.rfile = self.request.makefile("rb")
                        self.wfile = self.request.makefile("wb", buffering=0)
                        tls = True
                    elif verb == "AUTH" and tls:
                        _, user, password = base64.b64decode(text.split()[2]).split(b"\0")
                        sink.logins.append((user.decode(), password.decode()))
                        self.wfile.write(b"235 ok\r\n")
                    elif verb == "MAIL":
                        mail = Mail(text.split(":", 1)[1].strip(" <>"), [], b"")
                        self.wfile.write(b"250 ok\r\n")
                    elif verb == "RCPT":
                        mail.recipients.append(text.split(":", 1)[1].strip(" <>"))
                        self.wfile.write(b"250 ok\r\n")
                    elif verb == "DATA":
                        self.wfile.write(b"354 go\r\n")
                        chunks = []
                        while (chunk := self.rfile.readline()) not in (b".\r\n", b""):
                            chunks.append(chunk[1:] if chunk.startswith(b"..") else chunk)
                        mail.data = b"".join(chunks)
                        sink.mails.append(mail)
                        self.wfile.write(b"250 queued\r\n")
                    elif verb == "QUIT":
                        self.wfile.write(b"221 bye\r\n")
                        return
                    else:
                        self.wfile.write(b"502 no\r\n")

            def _reply(self, code, lines):
                for i, item in enumerate(lines):
                    sep = " " if i == len(lines) - 1 else "-"
                    self.wfile.write(f"{code}{sep}{item}\r\n".encode())

        self._server = type("Server", (_Threaded, socketserver.TCPServer), {})(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class SyslogSink:
    """A syslog receiver over `tcp`, `tls` (RFC 5425 octet-counted frames) or `udp` (one message per datagram).

    `.messages` holds each message as bytes, without its frame; `.wait(n)` blocks until n arrived."""

    def __init__(self, transport, pair=None):
        self.messages = []
        self._arrived = threading.Condition()
        sink = self
        context = _server_context(pair) if transport == "tls" else None

        def keep(message):
            with sink._arrived:
                sink.messages.append(message)
                sink._arrived.notify_all()

        class Stream(socketserver.BaseRequestHandler):
            def handle(self):
                conn = context.wrap_socket(self.request, server_side=True) if context else self.request
                buffer = b""
                while True:
                    while b" " in buffer:
                        count, rest = buffer.split(b" ", 1)
                        if len(rest) < int(count):
                            break
                        keep(rest[:int(count)])
                        buffer = rest[int(count):]
                    data = conn.recv(65536)
                    if not data:
                        return
                    buffer += data

        class Datagram(socketserver.BaseRequestHandler):
            def handle(self):
                keep(self.request[0])

        if transport == "udp":
            self._server = type("Server", (_Threaded, socketserver.UDPServer), {})(("127.0.0.1", 0), Datagram)
        else:
            self._server = type("Server", (_Threaded, socketserver.TCPServer), {})(("127.0.0.1", 0), Stream)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def wait(self, count, timeout=5):
        with self._arrived:
            self._arrived.wait_for(lambda: len(self.messages) >= count, timeout)
        return self.messages[:count]

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeAws(FakeHttp):
    """CloudTrail `LookupEvents` for one reader key, on `.url`. It checks every request's Signature Version 4 with
    its own computation from `secret` (a wrong or missing signature is a 403 and counts in `.unsigned`), then
    serves `.events` (see `add`) for the request's region, `AccessKeyId` attribute and time window, newest first,
    `page_size` to a page.

    `.lookups` lists the signed requests as (region, key id or None). `fail_at[n] = (status, body)` answers the
    n-th signed request (from 1) with that instead. With `echo`, a failure's body repeats the request's headers
    and body, as a careless provider might. An event added with `always=True` is served whatever key was asked.
    """
    AUTHORIZATION = re.compile(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([a-z0-9-]+)/cloudtrail/aws4_request, "
                               r"SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})")
    TARGET = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"

    def __init__(self, access_key, secret):
        super().__init__()
        self.access_key, self.secret = access_key, secret
        self.events, self.lookups, self.fail_at = [], [], {}
        self.unsigned, self.page_size, self.echo = 0, 50, False
        self.route("POST", "/", self._lookup)

    def add(self, key, at, region="us-east-1", event_id=None, name="GetCallerIdentity", ip="198.51.100.7",
            always=False):
        event_id = event_id or f"evt-{len(self.events) + 1:04d}"
        inner = {"eventID": event_id, "eventName": name, "eventSource": "sts.amazonaws.com", "awsRegion": region,
                 "sourceIPAddress": ip, "userAgent": "aws-cli/2.15.0", "userIdentity": {"accessKeyId": key}}
        self.events.append({"region": region, "always": always, "entry": {
            "EventId": event_id, "EventName": name, "EventSource": "sts.amazonaws.com", "AccessKeyId": key,
            "EventTime": at.timestamp(), "Username": "honey", "CloudTrailEvent": json.dumps(inner)}})
        return event_id

    def _region(self, request):
        """The region a correctly signed request names; None for any other request."""
        found = self.AUTHORIZATION.fullmatch(request.headers.get("Authorization", ""))
        if not found:
            return None
        access_key, day, region, names, signature = found.groups()
        signed = names.split(";")
        stamp = request.headers.get("X-Amz-Date", "")
        if (access_key != self.access_key or not {"host", "x-amz-date", "x-amz-target"} <= set(signed)
                or stamp[:8] != day or request.headers.get("X-Amz-Target") != self.TARGET
                or any(request.headers.get(name) is None for name in signed)):
            return None
        try:
            sent = datetime.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            return None
        if abs((datetime.datetime.now(datetime.timezone.utc) - sent).total_seconds()) > 300:
            return None
        canonical = "\n".join(["POST", "/", "", *(f"{name}:{request.headers[name].strip()}" for name in signed),
                               "", names, hashlib.sha256(request.body).hexdigest()])
        scope = f"{day}/{region}/cloudtrail/aws4_request"
        text = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        key = ("AWS4" + self.secret).encode()
        for part in (day, region, "cloudtrail", "aws4_request", text):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        return region if hmac.compare_digest(key.hex(), signature) else None

    def _echo(self, request, body):
        if self.echo:
            body = {**body, "headers": dict(request.headers.items()), "request": request.body.decode()}
        return body

    def _lookup(self, request):
        region = self._region(request)
        if region is None:
            self.unsigned += 1
            return 403, self._echo(request, {"__type": "InvalidSignatureException"})
        asked = request.json()
        attributes = asked.get("LookupAttributes", [])
        key = attributes[0]["AttributeValue"] if attributes else None
        self.lookups.append((region, key))
        if len(self.lookups) in self.fail_at:
            status, body = self.fail_at[len(self.lookups)]
            return status, self._echo(request, body) if isinstance(body, dict) else body
        found = [event["entry"] for event in self.events
                 if event["region"] == region and (event["always"] or key in (None, event["entry"]["AccessKeyId"]))
                 and asked["StartTime"] <= event["entry"]["EventTime"] <= asked["EndTime"]]
        found.sort(key=lambda entry: -entry["EventTime"])
        first = int(asked.get("NextToken") or 0)
        size = min(self.page_size, asked.get("MaxResults", 50))
        page = {"Events": found[first:first + size]}
        if first + size < len(found):
            page["NextToken"] = str(first + size)
        return 200, page


def _echoed(request, body):
    return {**body, "headers": dict(request.headers.items()), "request": request.body.decode()}


class FakeGraph(FakeHttp):
    """Microsoft Graph's sign-in log and the identity platform's token endpoint for one app registration.

    `.url` is both the connector's `url` and its `auth_url`. The token endpoint gives a token only for the right
    tenant, client id, client secret, grant and `<url>/.default` scope (else 401, counted in `.refused`); the
    sign-in routes answer only that token. `.sign_ins` holds the rows (see `add`): user sign-ins are served on
    v1.0 by `userPrincipalName`, service-principal sign-ins only on beta with the `servicePrincipal` event-type
    filter, by `appId`; both by the filter's `createdDateTime ge`. `page_size` rows to a page, linked with
    `@odata.nextLink`; `next_link` replaces the first page's link. `.queries` lists (path, identifiers asked).
    With `echo`, a refusal repeats the request, as a careless provider might.
    """
    USERS, SERVICE_PRINCIPALS = "/v1.0/auditLogs/signIns", "/beta/auditLogs/signIns"

    def __init__(self, tenant, client_id, client_secret):
        super().__init__()
        self.tenant, self.client_id, self.client_secret = tenant, client_id, client_secret
        self.sign_ins, self.queries, self.tokens = [], [], []
        self.refused, self.page_size, self.next_link, self.echo, self.fail_reads = 0, 50, None, False, None
        self.route("POST", f"/{tenant}/oauth2/v2.0/token", self._token)
        self.route("GET", self.USERS, self._read)
        self.route("GET", self.SERVICE_PRINCIPALS, self._read)

    def add(self, at, user=None, app=None, ip="203.0.113.50", error=0, id=None):
        row = {"id": id or f"signin-{len(self.sign_ins) + 1:04d}",
               "createdDateTime": at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",  # Seven digits, as Graph writes.
               "ipAddress": ip, "status": {"errorCode": error}, "appDisplayName": "Azure Portal",
               "clientAppUsed": "Browser"}
        row.update({"appId": app, "servicePrincipalName": "honey-app"} if app else {"userPrincipalName": user})
        self.sign_ins.append(row)
        return row["id"]

    def _token(self, request):
        form = {name: values[0] for name, values in parse_qs(request.body.decode()).items()}
        if form != {"grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret, "scope": f"{self.url}/.default"}:
            self.refused += 1
            body = {"error": "invalid_client"}
            return 401, _echoed(request, body) if self.echo else body
        self.tokens.append(f"graph-token-{len(self.tokens) + 1}")
        return 200, {"token_type": "Bearer", "expires_in": 3599, "access_token": self.tokens[-1]}

    def _read(self, request):
        parts = urlsplit(request.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        if not self.tokens or request.headers.get("Authorization") != f"Bearer {self.tokens[-1]}":
            self.refused += 1
            return 401, {"error": {"code": "InvalidAuthenticationToken"}}
        if self.fail_reads:
            status, body = self.fail_reads
            return status, _echoed(request, body) if self.echo else body
        expression = query.get("$filter", "")
        service = parts.path == self.SERVICE_PRINCIPALS
        if service != ("signInEventTypes/any(t: t eq 'servicePrincipal')" in expression):
            return 400, {"error": {"code": "BadRequest"}}
        field = "appId" if service else "userPrincipalName"
        asked = re.findall(rf"{field} eq '([^']*)'", expression)
        since = re.search(r"createdDateTime ge (\S+)", expression).group(1)
        if "$skip" not in query:
            self.queries.append((parts.path, asked))
        found = [row for row in self.sign_ins if (row.get(field) or "").lower() in asked or (not asked and not service)]
        found = [row for row in found if row["createdDateTime"] >= since]
        first = int(query.get("$skip", 0))
        page = {"value": found[first:first + self.page_size]}
        if first + self.page_size < len(found):
            page["@odata.nextLink"] = self.next_link or (
                f"{self.url}{parts.path}?$filter={expression}&$skip={first + self.page_size}".replace(" ", "%20"))
        return 200, page


class FakeGcpLogging(FakeHttp):
    """Cloud Logging `entries:list` and Google's token endpoint for one service account.

    `.url` is the connector's `url`; `.auth_url` its token endpoint. The token endpoint checks the assertion: an
    RS256 JWT signed by `public_key`, from `email`, for the logging read scope, with this endpoint as audience and
    a lifetime of at most an hour around now (else 400, counted in `.refused`). `entries:list` answers only that
    token, for `projects/<project>`, the entries (see `add`) whose principal the filter names, `page_size` to a
    page. `.queries` lists the principals asked. With `echo`, a refusal repeats the request.
    """
    SCOPE = "https://www.googleapis.com/auth/logging.read"

    def __init__(self, project, email, public_key):
        super().__init__()
        self.project, self.email, self.public_key = project, email, public_key
        self.entries, self.queries, self.tokens, self.claims = [], [], [], []
        self.refused, self.page_size, self.echo, self.fail_reads = 0, 50, False, None
        self.auth_url = self.url + "/token"
        self.route("POST", "/token", self._token)
        self.route("POST", "/v2/entries:list", self._list)

    def add(self, principal, at, ip="192.0.2.77", method="storage.buckets.list", insert_id=None, resource=None,
            service="storage.googleapis.com", code=7):
        """`resource` is the entry's resourceName; a bucket's also gives the entry its monitored resource, as Google
        does. A `principal` of None is one Google left out."""
        entry = {"insertId": insert_id or f"entry{len(self.entries) + 1:04d}",
                 "timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z",  # Nine digits, as Cloud Logging writes.
                 "logName": f"projects/{self.project}/logs/cloudaudit.googleapis.com%2Fdata_access",
                 "protoPayload": {"serviceName": service, "methodName": method,
                                  "authenticationInfo": {"principalEmail": principal} if principal else {},
                                  **({"status": {"code": code}} if code else {}),
                                  **({"resourceName": resource} if resource else {}),
                                  "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": "gcloud/460.0"}}}
        if resource and resource.startswith("projects/_/buckets/"):
            entry["resource"] = {"type": "gcs_bucket", "labels": {"bucket_name": resource.split("/")[3]}}
        self.entries.append(entry)
        return entry["insertId"]

    @staticmethod
    def _asked(expression, entry):
        """Whether the filter's names find `entry`: `=(...)` is the whole value, `:(...)` a part of it."""
        def names(field):
            found = re.search(re.escape(field) + r"[=:]\(([^)]*)\)", expression)
            return re.findall(r'"([^"]*)"', found.group(1)) if found else []
        payload = entry["protoPayload"]
        bucket = entry.get("resource", {}).get("labels", {}).get("bucket_name")
        return (payload["authenticationInfo"].get("principalEmail") in names("principalEmail")
                or payload["serviceName"] == "secretmanager.googleapis.com" and any(
                    part in payload.get("resourceName", "") for part in names("protoPayload.resourceName"))
                or bucket is not None and bucket in names("resource.labels.bucket_name"))

    def _claims(self, form):
        """The claims of a valid assertion; None otherwise."""
        def decode(part):
            return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        try:
            header, claims, signature = form["assertion"].split(".")
            self.public_key.verify(decode(signature), f"{header}.{claims}".encode(), padding.PKCS1v15(),
                                   hashes.SHA256())
            header, claims = json.loads(decode(header)), json.loads(decode(claims))
        except (KeyError, ValueError, InvalidSignature):
            return None
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        good = (form.get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer"
                and header.get("alg") == "RS256" and header.get("typ") == "JWT"
                and {key: claims.get(key) for key in ("iss", "scope", "aud")} == {
                    "iss": self.email, "scope": self.SCOPE, "aud": self.auth_url}
                and set(claims) == {"iss", "scope", "aud", "iat", "exp"}
                and now - 60 <= claims["iat"] <= now + 60 and 0 < claims["exp"] - claims["iat"] <= 3600)
        return claims if good else None

    def _token(self, request):
        claims = self._claims({name: values[0] for name, values in parse_qs(request.body.decode()).items()})
        if claims is None:
            self.refused += 1
            body = {"error": "invalid_grant"}
            return 400, _echoed(request, body) if self.echo else body
        self.claims.append(claims)
        self.tokens.append(f"gcp-token-{len(self.tokens) + 1}")
        return 200, {"token_type": "Bearer", "expires_in": 3599, "access_token": self.tokens[-1]}

    def _list(self, request):
        if not self.tokens or request.headers.get("Authorization") != f"Bearer {self.tokens[-1]}":
            self.refused += 1
            return 401, {"error": {"status": "UNAUTHENTICATED"}}
        if self.fail_reads:
            status, body = self.fail_reads
            return status, _echoed(request, body) if self.echo else body
        asked = request.json()
        expression = asked.get("filter", "")
        if asked.get("resourceNames") != [getattr(self, "view", None) or f"projects/{self.project}"] or "cloudaudit.googleapis.com" not in expression:
            return 400, {"error": {"status": "INVALID_ARGUMENT"}}
        named = re.search(r"principalEmail=\(([^)]*)\)", expression)
        principals = re.findall(r'"([^"]*)"', named.group(1)) if named else None
        since = re.search(r'timestamp>="([^"]+)"', expression).group(1)
        if "pageToken" not in asked:
            self.queries.append(principals)
        everything = not re.search(r"(principalEmail|resourceName|bucket_name)[=:]", expression)
        found = [entry for entry in self.entries if entry["timestamp"] >= since and (
            everything or self._asked(expression, entry))]
        first = int(asked.get("pageToken") or 0)
        size = min(self.page_size, asked.get("pageSize", 50))
        page = {"entries": found[first:first + size]}
        if first + size < len(found):
            page["nextPageToken"] = str(first + size)
        return 200, page


class FakeSentinel(FakeHttp):
    """The identity platform's token endpoint and an Azure Monitor data collection endpoint for one app registration
    and one data collection rule's stream. A token is given only for the right tenant, client id, secret, grant
    and the Logs Ingestion scope (else 401, counted in `.refused`); the stream takes only that token (else 401)
    and a JSON array of at most 1 MB (else 413), as Azure does. `.rows` holds every accepted row; `.answer`, when
    set, is returned to the next ingestion instead."""
    SCOPE = "https://monitor.azure.com//.default"

    def __init__(self, tenant, client_id, client_secret, dcr, stream="Custom-DeceptionfieldEvents"):
        super().__init__()
        self.tenant, self.client_id, self.client_secret = tenant, client_id, client_secret
        self.rows, self.tokens, self.refused, self.posts, self.answer = [], [], 0, [], None
        self.route("POST", f"/{tenant}/oauth2/v2.0/token", self._token)
        self.route("POST", f"/dataCollectionRules/{dcr}/streams/{stream}", self._ingest)

    def _token(self, request):
        form = {name: values[0] for name, values in parse_qs(request.body.decode()).items()}
        if form != {"grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret, "scope": self.SCOPE}:
            self.refused += 1
            return 401, {"error": "invalid_client"}
        self.tokens.append(f"monitor-token-{len(self.tokens) + 1}")
        return 200, {"token_type": "Bearer", "expires_in": 3599, "access_token": self.tokens[-1]}

    def _ingest(self, request):
        self.posts.append(request)
        if "api-version=2023-01-01" not in request.path:
            return 400, {"error": {"code": "InvalidApiVersion"}}
        if not self.tokens or request.headers.get("authorization") != f"Bearer {self.tokens[-1]}":
            return 401, {"error": {"code": "InvalidToken"}}
        if len(request.body) > 1_000_000:
            return 413, {"error": {"code": "ContentLengthLimitExceeded"}}
        if self.answer:
            answer, self.answer = self.answer, None
            return answer
        rows = json.loads(request.body)
        if not isinstance(rows, list) or not all("TimeGenerated" in row for row in rows):
            return 400, {"error": {"code": "InvalidContent"}}
        self.rows += rows
        return 204, b""
