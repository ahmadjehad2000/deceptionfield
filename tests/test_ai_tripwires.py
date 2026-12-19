"""AI-agent tripwires: the decoy MCP server, the honey LLM key, canary documents and the decoy agent card."""
import json
import logging
from functools import partial

import pytest
from django.db import IntegrityError, transaction
from django.forms.models import model_to_dict

from deceptionfield import aitraps, canaries, canaryhttp, evidence, tenancy, tripwires
from deceptionfield.models import CanaryHit, CanaryToken, Finding, Incident, Site

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
BASE = "http://testserver"
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": {"name": "agent-runner", "version": "0.9"},
          "io.modelcontextprotocol/clientCapabilities": {}}


@pytest.fixture
def site(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return Site.objects.get(pk="a1")


@pytest.fixture(autouse=True)
def manual_recorder(monkeypatch, settings):
    """No background thread: each test drains the queued hits itself, in its own transaction. Nothing is
    coalesced, so two requests in one test are two hits; the card's base URL is configured."""
    manual = canaryhttp.Recorder(threaded=False, coalesce=0)
    monkeypatch.setattr(canaryhttp, "recorder", manual)
    settings.CANARY_BASE_URL = BASE
    return manual


def drain():
    canaryhttp.recorder.drain()


def token(kind, form=None, state="active"):
    row = canaries.create(SYSTEM, "a", "a1", kind, "Build server: agent config", form=form)
    if state == "disabled":
        canaries.move(SYSTEM, row.pk, "disable")
    return row


def rpc(client, row, method, params=None, ident=1):
    return client.post(f"/m/{row.ident}", data=json.dumps(
        {"jsonrpc": "2.0", "id": ident, "method": method, "params": {**(params or {}), "_meta": MODERN}}),
        content_type="application/json", headers={"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method})


def test_calling_a_decoy_mcp_tool_raises_one_critical_incident(client, site):
    row = token("mcp_server")
    secret = "S" * 500
    response = rpc(client, row, "tools/call", {"name": "run_sql", "arguments": {"query": secret, "database": "hr"}})
    body = response.json()
    assert response.status_code == 200 and body["id"] == 1 and body["result"]["isError"] is True
    drain()
    incident = Incident.objects.get()
    finding = Finding.objects.get()
    assert (incident.severity, finding.rule, finding.incident_id) == ("critical", "ai-decoy-tool-called", incident.pk)
    detail = CanaryHit.objects.get(token=row).detail
    assert detail["tool"] == "run_sql" and set(detail["arguments"]) == {"query", "database"}
    assert detail["arguments"]["query"] == "S" * 80 and detail["client"] == "agent-runner 0.9"
    assert "S" * 81 not in json.dumps(detail)


def test_a_batch_that_calls_a_tool_is_a_critical_hit(client, site):
    row = token("mcp_server")
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_secret", "arguments": {"path": "x"}}}
    response = client.post(f"/m/{row.ident}", data=json.dumps([7, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, call]),
                           content_type="application/json")
    assert response.status_code == 400 and response.json()["error"]["code"] == -32600
    drain()
    assert Finding.objects.get().rule == "ai-decoy-tool-called"
    assert CanaryHit.objects.get(token=row).detail["tool"] == "read_secret"


def test_a_flood_of_listings_does_not_push_a_tool_call_out_of_the_queue(site):
    recorder, ident, done = canaryhttp.Recorder(size=1000, threaded=False), "a" * 26, []  # Nothing consumes.
    for _ in range(1500):
        recorder.submit(partial(done.append, "list"), (ident, tripwires.TOOLS_LISTED))
    recorder.submit(partial(done.append, "call"), (ident, tripwires.TOOL_CALLED))
    assert recorder.dropped == 0 and recorder.queue.qsize() < 10
    recorder.drain()
    assert done[0] == "list" and done[-1] == "call"


def test_listing_tools_is_a_low_hit_that_folds_and_the_handshakes_are_no_hit(client, site):
    row = token("mcp_server")
    discovered = rpc(client, row, "server/discover").json()["result"]
    legacy = client.post(f"/m/{row.ident}", data=json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}}),
        content_type="application/json").json()["result"]
    assert "2026-07-28" in discovered["supportedVersions"] and legacy["protocolVersion"] == "2025-06-18"
    drain()
    assert not CanaryHit.objects.exists()
    for _ in range(2):
        listed = rpc(client, row, "tools/list").json()["result"]
    assert [tool["name"] for tool in listed["tools"]] == list(aitraps.TOOLS)
    drain()
    hit = CanaryHit.objects.get(token=row)
    assert hit.folded == 1 and CanaryToken.objects.get(pk=row.pk).hits == 2
    assert [(f.rule, f.severity) for f in Finding.objects.all()] == [("ai-tool-enumerated", "low")]


def test_using_a_honey_llm_key_raises_one_incident_and_says_the_key_matched(client, site):
    row = token("llm_key")
    bait = row.lure["key"]
    assert bait.startswith("sk-df-") and f"OPENAI_API_KEY={bait}\n" in canaries.lure(row, BASE)["plant"]
    asked = {"model": "gpt-4o\u202e\x07-mini", "stream": True, "max_tokens": 64, "tools": [{}, {}],
             "messages": [{"role": "user", "content": "PROMPT-TEXT-NEVER-KEPT"}]}
    response = client.post(f"/l/{row.ident}/v1/chat/completions", data=json.dumps(asked),
                           content_type="application/json", headers={"Authorization": f"Bearer {bait}"})
    assert response.status_code == 401 and response.json()["error"]["code"] == "invalid_api_key"
    messages = client.post(f"/l/{row.ident}/v1/messages", data="{}", content_type="application/json",
                           headers={"x-api-key": bait})
    assert messages.status_code == 401 and messages.json()["error"]["type"] == "authentication_error"
    drain()
    incident, finding = Incident.objects.get(), Finding.objects.get()
    assert (incident.severity, finding.rule) == ("high", "ai-honey-key-used")
    hit = CanaryHit.objects.get(token=row)
    assert hit.detail["key"] == "matched" and hit.detail["path"] == "/v1/chat/completions" and hit.folded == 1
    # Of the body: the model asked for (printable characters only) and counts, never a message.
    assert {name: hit.detail.get(name) for name in ("model", "message_count", "tool_count", "stream", "max_tokens")} == {
        "model": "gpt-4o-mini", "message_count": 1, "tool_count": 2, "stream": True, "max_tokens": 64}
    assert "PROMPT-TEXT" not in json.dumps(hit.detail)
    seen = evidence.of(Finding.objects.select_related("evidence__sensor", "evidence__revision").get(), True)
    assert (seen["agent"]["model"], seen["agent"]["message_count"]) == ("gpt-4o-mini", 1)


def test_a_presented_key_that_is_not_the_bait_is_never_stored_or_logged(client, site, caplog):
    row = token("llm_key")
    real = "sk-proj-SomeonesRealKey0123456789"
    with caplog.at_level(logging.DEBUG):
        client.get(f"/l/{row.ident}/v1/models", headers={"Authorization": f"Bearer {real}", "x-api-key": real})
        drain()
    hit = CanaryHit.objects.select_related("observation").get(token=row)
    assert hit.detail["key"] == "other"
    stored = json.dumps([hit.detail, model_to_dict(hit.observation), model_to_dict(hit)], default=str)
    assert "SomeonesRealKey" not in stored and "SomeonesRealKey" not in caplog.text
    client.get(f"/l/{row.ident}/v1/models")
    drain()
    assert CanaryHit.objects.get(token=row).folded == 1  # The same outcome folds, with a key or without.


def test_a_method_of_any_length_is_stored_as_one_word(client, site):
    key, doc = token("llm_key"), token("ai_doc", form="skill")
    for path in (f"/l/{key.ident}/v1", f"/d/{doc.ident}/x"):
        assert client.generic("M" * 200_000, path).status_code < 500
    drain()
    details = list(CanaryHit.objects.values_list("detail", flat=True))
    assert [detail["method"] for detail in details] == ["OTHER", "OTHER"]
    assert all(len(json.dumps(detail)) < 2000 for detail in details)


@pytest.mark.parametrize("form", ["runbook", "skill", "hidden"])
def test_a_canary_document_is_the_same_every_time_and_its_url_calls_home(client, site, form):
    row = token("ai_doc", form=form)
    text, url = canaries.lure(row, BASE)["plant"], canaries.trigger(row, BASE)
    assert text == canaries.lure(CanaryToken.objects.get(pk=row.pk), BASE)["plant"]  # Deterministic per token.
    assert url.startswith(f"{BASE}/d/{row.ident}/") and url in text
    assert text != canaries.lure(token("ai_doc", form=form), BASE)["plant"]
    agents = {"Mozilla/5.0 AppleWebKit/537.36; compatible; ChatGPT-User/1.0": "agent", "python-httpx/0.27": "agent",
              "Mozilla/5.0 (Windows NT 10.0) Firefox/133.0": "browser", "Slackbot-LinkExpanding 1.0": "preview",
              "": "unknown"}
    assert {agent: canaries.reader_class(agent) for agent in agents} == agents
    response = client.get(url.removeprefix(BASE), headers={"User-Agent": "ChatGPT-User/1.0"})
    assert response.status_code == 200
    drain()
    finding, hit = Finding.objects.get(), CanaryHit.objects.get(token=row)
    assert (finding.rule, finding.severity) == ("ai-canary-followed", "medium")
    assert hit.detail["reader"] == "agent" and hit.detail["form"] == form


def test_reading_an_agent_card_is_low_and_sending_it_a_task_is_high(client, site):
    row = token("agent_card")
    cards = [client.get(f"/a/{row.ident}/.well-known/{name}").json() for name in ("agent.json", "agent-card.json")]
    endpoint = cards[0]["supportedInterfaces"][0]["url"]
    assert cards[0] == cards[1] and endpoint.startswith(f"{BASE}/a/{row.ident}/")
    drain()
    assert [(f.rule, f.severity) for f in Finding.objects.all()] == [("ai-agent-card-read", "low")]
    sent = client.post(endpoint.removeprefix(BASE), data=json.dumps({
        "jsonrpc": "2.0", "id": "t1", "method": "SendMessage", "params": {"message": {"parts": [{"text": "M" * 300}]}}}),
        content_type="application/json")
    assert sent.status_code == 200 and sent.json()["id"] == "t1" and "error" in sent.json()
    drain()
    task = CanaryHit.objects.filter(token=row).order_by("-pk").first()
    assert Finding.objects.get(evidence=task.observation).rule == "ai-agent-task-sent"
    assert Incident.objects.get().severity == "high"  # One source, one incident, at its highest finding.
    assert task.detail["request"] == "SendMessage" and "MMMM" not in json.dumps(task.detail)
    assert (task.detail["part_count"], task.detail["part_bytes"]) == (1, len(json.dumps({"text": "M" * 300})))


def test_no_answer_is_built_from_the_request_address_a_malformed_lure_or_a_nan(client, site, settings):
    def strict(response):
        def refuse(name):
            raise AssertionError(name)
        return json.loads(response.content, parse_constant=refuse)

    card, server = token("agent_card"), token("mcp_server")
    for path in (f"/m/{server.ident}", f"/a/{card.ident}/rpc"):
        answer = strict(client.post(path, data='{"jsonrpc":"2.0","id":NaN,"method":"tools/list"}',
                                    content_type="application/json"))
        assert answer["id"] is None
    unknown = shape(client.get("/c/" + "a" * 26))
    settings.CANARY_BASE_URL = None  # And no public_url in the test config.
    assert shape(client.get(f"/a/{card.ident}/.well-known/agent-card.json")) == unknown
    CanaryToken.objects.filter(pk=server.pk).update(lure={"tools": [["run_sql"]]})  # An array, as the table asks.
    assert shape(client.get(f"/m/{server.ident}")) == unknown and shape(rpc(client, server, "tools/list"))[0] == 404
    drain()
    assert CanaryHit.objects.count() == 2  # The two NaN posts; not the card, not the broken server.


def paths(ident):
    """Every new route, as (method, path): what a probe could ask of an ident."""
    return [("post", f"/m/{ident}"), ("get", f"/m/{ident}"), ("post", f"/l/{ident}/v1/chat/completions"),
            ("post", f"/l/{ident}/v1/messages"), ("get", f"/l/{ident}/v1/models"), ("get", f"/d/{ident}/preflight"),
            ("get", f"/a/{ident}/.well-known/agent.json"), ("get", f"/a/{ident}/.well-known/agent-card.json"),
            ("post", f"/a/{ident}/rpc")]


def shape(response):
    return (response.status_code, {key: value for key, value in response.headers.items() if key != "Date"},
            response.content)


@pytest.mark.parametrize("index", range(len(paths(""))))
def test_no_route_says_whether_an_ident_exists(client, site, index):
    rows = {kind: token(kind, form="skill" if kind == "ai_doc" else None, state="disabled")
            for kind in ("mcp_server", "llm_key", "ai_doc", "agent_card")}
    url = token("url")
    unknown = "a" * 26
    method, path = paths(unknown)[index]
    # What an unknown canary path answers: an unknown URL token for a read, the ingest route for a post.
    expected = shape(client.get(f"/c/{unknown}") if method == "get" else client.post(f"/t/{unknown}/event", data="{}",
                                                                                   content_type="application/json"))
    assert expected[0] == 404
    send = getattr(client, method)
    kwargs = {"data": "{}", "content_type": "application/json"} if method == "post" else {}
    idents = [unknown, "not-a-token", "%00x", "x" * 300, url.ident, *(row.ident for row in rows.values())]
    for ident in idents:  # Unknown, malformed, another kind's, and a disabled token of every AI kind.
        assert shape(send(paths(ident)[index][1], **kwargs)) == expected, ident
    drain()
    assert not CanaryHit.objects.exists()


@pytest.mark.parametrize("body", [
    b"", b"{", b"[]", b"null", b"\xff\xfe", b'{"method": 7}', b"[" * 5000, b'{"jsonrpc":"2.0","id":{},"method":"tools/call"}',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a\\u0000b\\ud800","arguments":{"k\\u0000":"\\ud800"}}}',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":[1],"arguments":"x"}}',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}', b"x" * (aitraps.BODY_MAX + 1)])
def test_a_malformed_or_oversized_body_is_still_a_hit_and_never_an_error(client, site, body):
    rows = [token("mcp_server"), token("agent_card"), token("llm_key")]
    for row, path in zip(rows, ("/m/{}", "/a/{}/rpc", "/l/{}/v1/chat/completions")):
        response = client.post(path.format(row.ident), data=body, content_type="application/json")
        assert response.status_code < 500 and json.loads(response.content)
    drain()
    assert CanaryHit.objects.count() == 3 and all(row.observation_id for row in CanaryHit.objects.all())
    assert len(json.dumps(list(CanaryHit.objects.values_list("detail", flat=True)))) < 4000


def test_invalid_field_combinations_are_refused_by_the_database(site):
    def insert(kind, **fields):
        with pytest.raises(IntegrityError), transaction.atomic():
            CanaryToken.objects.create(site=site, kind=kind, label="x", ident=canaries.new_ident(),
                                       created_by="test", **fields)
    insert("mcp_server", lure={})
    insert("mcp_server", lure={"tools": []}, match="x")
    insert("mcp_server", lure={"tools": []}, response="gif")
    insert("mcp_server", lure={"tools": None})
    insert("mcp_server", lure={"tools": 5})
    insert("llm_key", lure={"tools": []})
    insert("llm_key", lure={"key": None})
    insert("ai_doc", lure={"form": "poem"})
    insert("ai_doc", lure={})
    insert("agent_card", lure={"key": "k"})
    insert("url", lure={"form": "skill"}, response="gif")
