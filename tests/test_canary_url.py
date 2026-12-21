"""URL canary hits: the public /c/<ident> route, what a hit records, and the 60 s rate cap."""
import http.client
import json
import threading
import time
from datetime import timedelta

import pytest
from django.contrib.sessions.models import Session
from django.core.wsgi import get_wsgi_application
from django.core.signals import request_finished
from django.db import close_old_connections, connection, connections, transaction
from django.test import RequestFactory
from django.utils import timezone

from deceptionfield import canaries, canaryhttp, services, tenancy
from deceptionfield.models import AuditEvent, CanaryHit, CanaryToken, Finding, Observation, Sensor, Site

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
LABEL = "Finance wiki: payroll page"


@pytest.fixture
def site(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return Site.objects.get(pk="a1")


@pytest.fixture(autouse=True)
def manual_recorder(monkeypatch):
    """No background thread: each test drains the queued hits itself, in its own transaction."""
    manual = canaryhttp.Recorder(threaded=False)
    monkeypatch.setattr(canaryhttp, "recorder", manual)
    return manual


def drain():
    canaryhttp.recorder.drain()


def token(response="gif", kind="url", state="active"):
    row = canaries.create(SYSTEM, "a", "a1", kind, LABEL, response=response if kind == "url" else None)
    if state == "disabled":
        canaries.move(SYSTEM, row.pk, "disable")
    return row


def headers_but_date(response):
    return {key: value for key, value in response.headers.items() if key != "Date"}


def shape(response):
    return response.status_code, headers_but_date(response), response.content


def test_gif_token_answers_gif(client, site):
    row = token()
    response = client.get(f"/c/{row.ident}")
    assert response.status_code == 200 and response["Content-Type"] == "image/gif"
    assert response.content == canaryhttp.GIF and len(canaryhttp.GIF) == 43
    assert response["Cache-Control"] == "no-store" and "Set-Cookie" not in response.headers
    assert not response.cookies
    assert not CanaryHit.objects.exists()  # Only queued.
    drain()
    assert CanaryHit.objects.filter(token=row).count() == 1


def test_disabled_gif_token_still_answers_gif(client, site):
    active, disabled = token(), token(state="disabled")
    first, second = client.get(f"/c/{active.ident}"), client.get(f"/c/{disabled.ident}")
    assert shape(first) == shape(second) and second.content == canaryhttp.GIF


def test_nonexistent_answers_like_notfound(client, site, settings):
    settings.CANARY_DNS_ZONE = "t.example.net"
    notfound = token("notfound")
    idents = [notfound.ident, token("notfound", state="disabled").ident, token(kind="dns").ident,
              "a" * 26, "not-a-token", "%00x", "x" * 300, ""]
    for method in ("get", "head", "post"):
        shapes = [shape(getattr(client, method)(f"/c/{ident}")) for ident in idents]
        shapes.append(shape(getattr(client, method)(f"/c/{notfound.ident}/Q3/report.pdf")))
        assert all(item == shapes[0] for item in shapes), method
        expected = {"get": 404, "head": 404, "post": 405}[method]
        assert shapes[0][0] == expected and shapes[0][1]["Cache-Control"] == "no-store"
    # Only the active notfound token recorded anything (its GETs and HEADs; never the POST).
    drain()
    assert set(CanaryHit.objects.values_list("token__ident", flat=True)) == {notfound.ident}


def test_head_has_no_body(client, site):
    for response in ("gif", "notfound"):
        row = token(response)
        get, head = client.get(f"/c/{row.ident}"), client.head(f"/c/{row.ident}")
        assert head.content == b"" and get.content
        assert head.status_code == get.status_code and headers_but_date(head) == headers_but_date(get)
        assert head["Content-Length"] == str(len(get.content))


def test_recording_runs_on_close(site):
    row = token()
    response = canaryhttp.hit(RequestFactory().get(f"/c/{row.ident}"), row.ident)
    assert response.content == canaryhttp.GIF
    assert not CanaryHit.objects.exists() and not Observation.objects.exists()
    drain()
    assert not CanaryHit.objects.exists()  # Nothing is queued before close().
    # As Django's test client does: request_finished would otherwise close the connection holding the test's transaction.
    request_finished.disconnect(close_old_connections)
    try:
        response.close()
        response.close()  # A second close queues nothing more.
    finally:
        request_finished.connect(close_old_connections)
    assert canaryhttp.recorder.queue.qsize() == 1
    drain()
    assert CanaryHit.objects.filter(token=row).count() == 1


def test_logged_in_session_untouched(client, site, django_user_model):
    row = token()
    client.force_login(django_user_model.objects.create_user("op", password="pw"))
    before = list(Session.objects.values_list("session_key", "session_data", "expire_date"))
    response = client.get(f"/c/{row.ident}")
    drain()
    assert response.status_code == 200 and not response.cookies and "Vary" not in response.headers
    assert list(Session.objects.values_list("session_key", "session_data", "expire_date")) == before


def test_detail_is_the_allowlist(client, site):
    row = token()
    client.get(f"/c/{row.ident}/Q3/report.pdf?a=1&b=2&a=3", headers={
        "User-Agent": "u" * 300, "Referer": "https://wiki.example/pages/payroll", "Accept-Language": "en-GB",
        "X-Forwarded-For": "198.51.100.1", "Via": "1.1 proxy", "X-Other": "dropped", "Cookie": "c=1"})
    drain()
    detail = CanaryHit.objects.get(token=row).detail
    assert set(detail) == {"method", "path", "query_names", "user_agent", "referer", "headers"}
    assert set(detail["headers"]) == {"Accept-Language", "X-Forwarded-For", "Via"}
    assert detail["query_names"] == ["a", "b"] and detail["path"] == "/Q3/report.pdf"
    assert detail["user_agent"] == "u" * 256 and detail["method"] == "GET"
    assert detail["referer"] == "https://wiki.example/pages/payroll"


def test_detail_limits(site):
    query = "&".join(f"{i}{'n' * 70}=v" for i in range(25))
    request = RequestFactory().get(f"/c/x?{query}", headers={"Via": "v" * 300})
    detail = canaryhttp.url_detail(request, "p" * 300)
    assert len(detail["query_names"]) == 20 and all(len(name) == 64 for name in detail["query_names"])
    assert len(detail["path"]) == 256 and detail["headers"] == {"Via": "v" * 256}
    assert detail["referer"] == "" and detail["user_agent"] == ""


def test_hit_never_stores_secrets(client, site):
    row = token()
    client.cookies["sessionid"] = "COOKIESECRET"
    client.get(f"/c/{row.ident}?key=QUERYSECRET", headers={
        "Authorization": "Bearer AUTHSECRET",
        "Referer": "https://user:PASSSECRET@wiki.example:8443/page?t=REFSECRET#FRAGSECRET"})
    drain()
    hit = CanaryHit.objects.get(token=row)
    assert hit.detail["referer"] == "https://wiki.example:8443/page" and hit.detail["query_names"] == ["key"]
    rows = [hit.detail, list(Observation.objects.values()), list(Finding.objects.values()),
            list(AuditEvent.objects.values())]
    text = json.dumps(rows, default=str)
    for secret in ("COOKIESECRET", "QUERYSECRET", "AUTHSECRET", "PASSSECRET", "REFSECRET", "FRAGSECRET", "Bearer"):
        assert secret not in text


def test_source_is_socket_peer(client, site):
    row = token()
    client.get(f"/c/{row.ident}", REMOTE_ADDR="203.0.113.9", headers={"X-Forwarded-For": "198.51.100.1"})
    drain()
    hit = CanaryHit.objects.get(token=row)
    assert hit.source == "203.0.113.9" and hit.detail["headers"]["X-Forwarded-For"] == "198.51.100.1"
    obs = hit.observation
    assert (obs.listener, obs.action, obs.outcome, obs.placement, obs.peer, obs.provenance, obs.peer_topology) == (
        "canary-url", "GET", "triggered", row.ident, "203.0.113.9", "canary-token", "unknown")
    assert obs.sensor == canaries.token_sensor(site)[0]
    row.refresh_from_db()
    assert row.hits == 1 and row.last_hit == hit.at == obs.observed


def test_disabled_hit_not_recorded(client, site):
    row = token(state="disabled")
    assert canaries.record(row.ident, "url", "203.0.113.9", {}) is None
    client.get(f"/c/{row.ident}")
    drain()
    row.refresh_from_db()
    assert not CanaryHit.objects.exists() and not Observation.objects.exists() and row.hits == 0


def test_other_kind_not_recorded(site, settings):
    settings.CANARY_DNS_ZONE = "t.example.net"
    row = token(kind="dns")
    assert canaries.record(row.ident, "url", "203.0.113.9", {}) is None
    assert canaries.record("a" * 26, "url", "203.0.113.9", {}) is None
    assert not CanaryHit.objects.exists()


def test_window_folds_repeat_hits(site):
    row, start = token(), timezone.now()
    first = canaries.record(row.ident, "url", "203.0.113.9", {"method": "GET"}, at=start)
    again = canaries.record(row.ident, "url", "203.0.113.9", {"method": "HEAD"}, at=start + timedelta(seconds=30))
    assert again.pk == first.pk and Observation.objects.count() == 1
    first.refresh_from_db()
    row.refresh_from_db()
    assert (first.folded, row.hits, row.last_hit) == (1, 2, start + timedelta(seconds=30))
    # Another address inside the window is another attacker: its own hit and observation (OPS-091).
    other = canaries.record(row.ident, "url", "203.0.113.10", {}, at=start + timedelta(seconds=40))
    assert other.pk != first.pk and other.folded == 0 and Observation.objects.count() == 2
    later = canaries.record(row.ident, "url", "203.0.113.9", {}, at=start + timedelta(seconds=61))
    assert later.pk != first.pk and later.folded == 0 and Observation.objects.count() == 3
    row.refresh_from_db()
    assert row.hits == 4


def test_window_folds_out_of_order_hits(site):
    row, start = token(), timezone.now()
    first = canaries.record(row.ident, "url", "203.0.113.9", {}, at=start + timedelta(seconds=10))
    again = canaries.record(row.ident, "url", "203.0.113.9", {}, at=start)
    assert again.pk == first.pk and Observation.objects.count() == 1
    first.refresh_from_db()
    row.refresh_from_db()
    assert (first.folded, row.hits, row.last_hit) == (1, 2, start + timedelta(seconds=10))


@pytest.mark.django_db(transaction=True)
def test_window_race(site):
    row, at = token(), timezone.now()
    barrier, results = threading.Barrier(2), []

    def hit():
        try:
            barrier.wait()
            results.append(canaries.record(row.ident, "url", "203.0.113.9", {}, at=at).pk)
        finally:
            connection.close()

    threads = [threading.Thread(target=hit) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 2 and results[0] == results[1]
    assert Observation.objects.count() == 1 and CanaryHit.objects.get().folded == 1
    row.refresh_from_db()
    assert row.hits == 2


def wait_for_lock_waiter(timeout=10):
    """Until some backend waits on a lock in this database; False on timeout."""
    deadline = time.monotonic() + timeout
    with connection.cursor() as cursor:
        while time.monotonic() < deadline:
            cursor.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                           "AND wait_event_type = 'Lock'")
            if cursor.fetchone()[0]:
                return True
            time.sleep(0.02)
    return False


@pytest.mark.django_db(transaction=True)
def test_hit_waiting_on_disable_records_nothing(site):
    """A hit that arrives while a disable holds the token row waits for it, then sees `disabled`."""
    row = token()
    locked, go, results = threading.Event(), threading.Event(), {}

    def disable():
        try:
            with transaction.atomic():
                CanaryToken.objects.select_for_update().get(pk=row.pk)
                locked.set()
                go.wait(10)
                canaries.move(SYSTEM, row.pk, "disable")
        finally:
            connection.close()

    def hit():
        try:
            locked.wait(10)
            results["hit"] = canaries.record(row.ident, "url", "203.0.113.9", {})
        finally:
            connection.close()

    threads = [threading.Thread(target=disable), threading.Thread(target=hit)]
    for thread in threads:
        thread.start()
    assert locked.wait(10)
    waited = wait_for_lock_waiter()
    go.set()
    for thread in threads:
        thread.join(10)
    assert waited, "the hit never waited on the token row"
    row.refresh_from_db()
    assert results["hit"] is None and row.state == "disabled"
    assert row.hits == 0 and not CanaryHit.objects.exists() and not Observation.objects.exists()


def test_token_sensor_is_inert(site):
    tenancy.create_site(SYSTEM, "a", "a2")
    sensor, revision = canaries.token_sensor(site)
    assert canaries.token_sensor(Site.objects.get(pk="a1")) == (sensor, revision)
    other, _ = canaries.token_sensor(Site.objects.get(pk="a2"))
    assert other != sensor and Sensor.objects.filter(group="canary").count() == 2
    assert sensor.name.startswith("canary-") and sensor.retired and sensor.credential == f"!{sensor.name}"
    assert services.operations(sensor) == [] and sensor.group == "canary" and sensor.revision_set.count() == 1
    assert revision.manifest == {"site": "a1", "sensor": sensor.name, "listeners": [], "placements": [],
                                 "provenance": "canary-token"}


def test_over_quota_hit_dropped(client, site):
    row = token()
    Site.objects.filter(pk="a1").update(quota=0)
    assert canaries.record(row.ident, "url", "203.0.113.9", {}) is None
    response = client.get(f"/c/{row.ident}")
    assert response.content == canaryhttp.GIF
    drain()
    row.refresh_from_db()
    assert row.hits == 0 and not CanaryHit.objects.exists() and not Observation.objects.exists()
    assert CanaryToken.objects.get(pk=row.pk).last_hit is None


def test_queue_full_drops_and_counts(site, caplog):
    small = canaryhttp.Recorder(size=1, threaded=False)
    small.submit(lambda: None)
    for _ in range(3):
        small.submit(lambda: None)
    assert small.dropped == 3 and small.queue.qsize() == 1
    assert [r.getMessage() for r in caplog.records if "Dropped" in r.getMessage()] == [
        "Dropped 1 canary hits: the recording queue is full"]  # Then quiet for a minute.


def test_failed_recording_logs_no_request_data(site, caplog):
    manual = canaryhttp.Recorder(threaded=False)

    def failing():
        raise ValueError("SECRET-IN-ERROR")
    manual.submit(failing)
    manual.drain()
    assert "Recording a canary hit failed: ValueError" in caplog.text and "SECRET" not in caplog.text


def test_over_quota_warning_once_a_minute(site, caplog, monkeypatch):
    monkeypatch.setattr(canaries, "_quota_logged", {})
    row = token()
    Site.objects.filter(pk="a1").update(quota=0)
    for _ in range(3):
        assert canaries.record(row.ident, "url", "203.0.113.9", {}) is None
    assert caplog.text.count("retention quota reached") == 1


@pytest.mark.django_db(transaction=True)
def test_real_server_answers_while_recording_blocks(site, monkeypatch):
    """Under waitress the answer, and the connection's next one, never wait for the recording."""
    from waitress import create_server

    monkeypatch.setattr(canaryhttp, "recorder", canaryhttp.Recorder())
    started, release, calls = threading.Event(), threading.Event(), []

    def blocked(*args, **kwargs):
        calls.append(args[0])
        started.set()
        release.wait(20)
    monkeypatch.setattr(canaries, "record", blocked)
    gif, gif_off = token().ident, token(state="disabled").ident
    missing, missing_off = token("notfound").ident, token("notfound", state="disabled").ident
    def close_worker_connections(**kwargs):  # Waitress threads would otherwise keep theirs past the test.
        connections.close_all()
    request_finished.connect(close_worker_connections)
    server = create_server(get_wsgi_application(), host="127.0.0.1", port=0, threads=2)
    runner = threading.Thread(target=server.run, daemon=True)
    runner.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.effective_port, timeout=5)

        def fetch(method, ident):
            conn.request(method, f"/c/{ident}")
            answer = conn.getresponse()
            body = answer.read()
            return answer.status, sorted((k, v) for k, v in answer.getheaders() if k != "Date"), body

        first = fetch("GET", gif)
        assert started.wait(5)  # The recorder now blocks on the first hit.
        for method in ("GET", "HEAD"):
            gifs = [fetch(method, ident) for ident in (gif, gif_off)]
            assert gifs[0] == gifs[1] and gifs[0][0] == 200
            misses = [fetch(method, ident) for ident in (missing, missing_off, "a" * 26, "x")]
            assert all(item == misses[0] for item in misses) and misses[0][0] == 404
            assert gifs[0][2] == (canaryhttp.GIF if method == "GET" else b"")
        assert first[2] == canaryhttp.GIF and calls == [gif]  # Still blocked on the first while all were answered.
        conn.close()
    finally:
        release.set()
        server.close()
        runner.join(5)
        request_finished.disconnect(close_worker_connections)


def test_worker_survives_a_failing_connection_check(monkeypatch):
    worker = canaryhttp.Recorder()
    failures, done = [1], threading.Event()

    def flaky():
        if failures:
            failures.pop()
            raise RuntimeError("database gone")
    monkeypatch.setattr(canaryhttp, "close_old_connections", flaky)
    worker.submit(lambda: None)  # Its connection check raises.
    worker.submit(done.set)
    assert done.wait(5) and worker.state == "running" and not failures


class WorkerKilled(BaseException):
    pass


def test_dead_worker_is_stopped_and_restarted(monkeypatch):
    monkeypatch.setattr(threading, "excepthook", lambda args: None)  # The death below is the point.
    monkeypatch.setattr(canaryhttp, "close_old_connections", lambda: None)
    worker = canaryhttp.Recorder()

    def kill():
        raise WorkerKilled
    worker.submit(kill)
    first = worker._thread
    first.join(5)
    assert not first.is_alive() and worker.state == "stopped"
    done = threading.Event()
    worker.submit(done.set)
    assert done.wait(5) and worker.state == "running" and worker._thread is not first


def test_drain_records_the_queue_and_waits_for_the_worker(monkeypatch):
    monkeypatch.setattr(canaryhttp, "close_old_connections", lambda: None)
    worker = canaryhttp.Recorder()
    release, started, ran = threading.Event(), threading.Event(), []

    def slow():
        started.set()
        release.wait(5)
        ran.append("slow")
    worker.submit(slow)
    assert started.wait(5)
    worker.submit(lambda: ran.append("queued"))
    threading.Timer(0.2, release.set).start()
    assert worker.drain(timeout=5) == 0  # The queued hit ran here; the worker's one finished in time.
    assert sorted(ran) == ["queued", "slow"]


def test_drain_is_bounded_by_its_timeout(monkeypatch):
    monkeypatch.setattr(canaryhttp, "close_old_connections", lambda: None)
    worker = canaryhttp.Recorder()
    release, started = threading.Event(), threading.Event()

    def stuck():
        started.set()
        release.wait(10)
    worker.submit(stuck)
    assert started.wait(5)
    begun = time.monotonic()
    try:
        assert worker.drain(timeout=0.3) == 1  # The worker's hit is still running: one left.
        assert time.monotonic() - begun < 2
    finally:
        release.set()


def test_only_url_tokens_queue_a_hit(client, site, settings, manual_recorder):
    settings.CANARY_DNS_ZONE = "canary.test"
    known, off = token(), token(response="notfound", state="disabled")
    dns = token(kind="dns")
    for ident in ("b" * 26, dns.ident, "not-an-ident", ""):  # Answered as notfound; nothing to record.
        client.get(f"/c/{ident}/x.pdf")
    assert manual_recorder.queue.qsize() == 0
    client.get(f"/c/{known.ident}")
    client.get(f"/c/{off.ident}")  # A URL token, disabled: queued, and record() ignores it.
    assert manual_recorder.queue.qsize() == 2
    drain()
    assert CanaryHit.objects.get().token_id == known.pk


def test_recorder_state_moves_only_through_its_table(monkeypatch):
    worker = canaryhttp.Recorder()
    assert worker.state == "stopped" and set(worker.TRANSITIONS.values()) == {"running", "stopped"}
    for state, event in [("stopped", "exit"), ("stopped", "restart"), ("running", "start")]:
        worker.state = state
        with pytest.raises(ValueError):
            worker._move(event)
        assert worker.state == state
    worker.state = "stopped"
    worker._move("start")
    worker._move("restart")
    worker._move("exit")
    assert worker.state == "stopped"


def test_first_drop_always_warns(site, caplog):
    worker = canaryhttp.Recorder(size=1, threaded=False)
    assert worker._drop_warned_at == float("-inf")  # No warning yet, as an explicit value.
    worker.submit(lambda: None)
    worker.submit(lambda: None)
    assert worker.dropped == 1 and "Dropped 1 canary hits" in caplog.text
