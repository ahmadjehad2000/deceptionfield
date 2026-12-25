"""Decoy replies on Docker Compose (DOC-002, replyrelay.py): the manager has no route out, so it asks the ai-worker
over their own internal network, and the ai-worker asks the self-hosted provider. These run the relay as a real HTTP
server, in threads with their own database connections, as the ai-worker does."""
import json
import logging
import socket
import urllib.error
import urllib.request

import pytest
from django.conf import settings
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import orgsettings, replies, replyrelay, upkeep, wire
from deceptionfield.models import Heartbeat, ReplyDay, Sensor
from deceptionfield.services import digest
from factories import SYSTEM
from fakes import FakeAi

pytestmark = pytest.mark.django_db(transaction=True)
SECRET_INPUT = "cat /root/.ssh/id_rsa # 7c1e"


@pytest.fixture
def provider(tenants, monkeypatch):
    made = []
    replies._cache.clear()

    def make(hosted=False, answer=None):
        fake = FakeAi("ollama", answer if answer is not None else {"text": "uid=0(root) gid=0(root)"})
        made.append(fake)
        monkeypatch.setitem(settings.CONFIG, "ai", {"lab": {"type": "ollama", "url": fake.url, "model": "small",
                                                            "hosted": hosted, "allow_private": True, "allow_http": True}})
        orgsettings.update(SYSTEM, ai_provider="lab")
        return fake

    yield make
    for fake in made:
        fake.close()


@pytest.fixture
def relay(monkeypatch):
    """The ai-worker's relay on a free loopback port, the manager pointed at it, and the ai-worker reporting."""
    server = replyrelay.start("127.0.0.1:0")
    monkeypatch.setenv("DF_AI_RELAY", f"http://127.0.0.1:{server.server_address[1]}{replyrelay.PATH}")
    Heartbeat.objects.update_or_create(service="ai-worker", defaults={"version": "t", "host": "t", "at": timezone.now()})
    yield server
    server.shutdown()
    server.server_close()


def sensor():
    return Sensor.objects.create(site_id="a1", name="ws-relay", credential=digest("ws-relay".ljust(64, "x")),
                                 capture="research", group="agent")


def ask(row, text="id"):
    return HttpClient().post("/wire/replies/", json.dumps({"surface": "shell", "session": "0b1c2d3e-bbbb", "input": text,
                                                          "persona": {"host": "web01"}}),
                             content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {row.name.ljust(64, 'x')}")


def post(server, body, key=None, path=replyrelay.PATH, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}", data=data, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {key if key is not None else replyrelay.key()}"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, None


def test_the_manager_gets_its_reply_through_the_ai_worker(provider, relay, caplog):
    fake = provider()
    caplog.set_level(logging.DEBUG)
    row = sensor()
    assert wire._replies_on(row)
    assert ask(row, SECRET_INPUT).json() == {"text": "uid=0(root) gid=0(root)"}
    [sent] = fake.sent  # The provider was reached by the relay, with the input as data.
    assert SECRET_INPUT in sent["messages"][1]["content"]
    assert ReplyDay.objects.get().calls == 1  # The manager keeps the budget ...
    assert ask(row, SECRET_INPUT).json()["text"] and len(fake.sent) == 1  # ... and the cache.
    assert SECRET_INPUT not in caplog.text


def test_the_relay_takes_only_its_key_its_path_and_its_contract(provider, relay):
    fake = provider()
    good = {"surface": "shell", "input": "id", "persona": {}}
    assert post(relay, good)[0] == 200
    assert post(relay, good, key="0" * 64)[0] == 401
    assert post(relay, good, key="")[0] == 401
    assert post(relay, good, path="/other")[0] == 404
    assert post(relay, {**good, "surface": "ftp"})[0] == 422
    assert post(relay, {**good, "extra": 1})[0] == 422
    assert post(relay, None, raw=b"x" * (replyrelay.BODY_MAX + 1))[0] == 413
    assert len(fake.sent) == 1


def test_the_relay_never_asks_a_hosted_provider(provider, relay):
    fake = provider(hosted=True)
    assert post(relay, {"surface": "shell", "input": "id", "persona": {}}) == (200, {"text": ""})
    assert fake.sent == []


def test_a_busy_relay_answers_at_once(provider, relay, monkeypatch):
    import threading
    provider()
    monkeypatch.setattr(replies, "slots", threading.BoundedSemaphore(1))
    replies.slots.acquire()
    assert post(relay, {"surface": "shell", "input": "id", "persona": {}})[0] == 503


def test_a_stopped_ai_worker_is_said_and_no_decoy_waits_for_it(provider, monkeypatch):
    provider()
    with socket.socket() as probe:  # A port nothing listens on.
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("DF_AI_RELAY", f"http://127.0.0.1:{port}{replyrelay.PATH}")
    row = sensor()
    client = row.site.client
    assert replies.status(client)["reason"] == replies.RELAY_DOWN and not replies.active(client)
    assert any("ai-worker" in p["text"] and "COMPOSE_PROFILES" in p["text"] for p in upkeep.status()["problems"])
    assert ask(row).json() == {"text": ""}
    Heartbeat.objects.create(service="ai-worker", version="t", host="t", at=timezone.now())
    assert replies.active(client)  # It reports, but the relay does not answer: the decoy gets its script.
    assert ask(row).json() == {"text": ""}


def test_without_the_relay_the_manager_calls_the_provider_itself(provider, monkeypatch):
    fake = provider()
    monkeypatch.delenv("DF_AI_RELAY", raising=False)
    assert ask(sensor()).json()["text"] == "uid=0(root) gid=0(root)" and len(fake.sent) == 1


def test_compose_puts_the_manager_and_the_ai_worker_alone_on_an_internal_network():
    import pathlib

    import yaml
    compose = yaml.safe_load((pathlib.Path(__file__).resolve().parents[2] / "deploy" / "compose.yaml").read_text("utf-8"))
    on_ai = sorted(name for name, service in compose["services"].items() if "ai" in service.get("networks", []))
    # `public` is the manager's other half, which the agents ask for replies.
    assert on_ai == ["ai-worker", "manager", "public"] and compose["networks"]["ai"] == {"internal": True}
    port = compose["services"]["ai-worker"]["environment"]["DF_AI_RELAY_LISTEN"].rsplit(":", 1)[1]
    assert compose["services"]["manager"]["environment"]["DF_AI_RELAY"] == f"http://ai-worker:{port}{replyrelay.PATH}"
    assert all("egress" not in compose["services"][name]["networks"] for name in ("manager", "public"))
    assert compose["services"]["public"]["environment"] == compose["services"]["manager"]["environment"]


def test_a_real_self_hosted_model_answers_every_surface_through_the_relay(tenants, relay, monkeypatch):
    """VER-009: a real Ollama behind the real relay, each surface within the decoy's 3-second budget. Skipped unless
    DF_LIVE_OLLAMA_URL names one (e.g. http://127.0.0.1:11434) and DF_LIVE_OLLAMA_MODEL a model it has pulled."""
    import os
    import time

    url, model = os.environ.get("DF_LIVE_OLLAMA_URL"), os.environ.get("DF_LIVE_OLLAMA_MODEL")
    if not url or not model:
        pytest.skip("set DF_LIVE_OLLAMA_URL and DF_LIVE_OLLAMA_MODEL")
    replies._cache.clear()
    monkeypatch.setitem(settings.CONFIG, "ai", {"lab": {"type": "ollama", "url": url, "model": model, "hosted": False,
                                                        "allow_private": True, "allow_http": True}})
    orgsettings.update(SYSTEM, ai_provider="lab")
    row = sensor()
    persona = {"host": "web01", "os": "Ubuntu 22.04.4 LTS", "user": "deploy", "server": "nginx/1.24.0", "model": model}
    for n, (surface, text) in enumerate((("shell", "uname -a"), ("http", "GET /admin/backup.php HTTP/1.1"), ("pop3", "RETR 1"),
                          ("ai-api", "Write a haiku about servers."))):
        started = time.monotonic()
        answer = HttpClient().post("/wire/replies/", json.dumps({"surface": surface, "session": f"0b1c2d3e-{n:04x}",
                                                                "input": text, "persona": persona}),
                                   content_type="application/json",
                                   HTTP_AUTHORIZATION=f"Bearer {row.name.ljust(64, 'x')}")
        took = time.monotonic() - started
        reply = answer.json()["text"]
        print(f"{surface} ({took:.1f} s): {reply[:200]!r}")
        assert answer.status_code == 200 and reply.strip(), surface
        assert took < replies.TIMEOUT + 1, (surface, took)

