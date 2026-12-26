"""Session replay: a research shell's terminal frames, accepted within bounds, shown with the evidence and exported
as an asciinema v2 recording to any reader of the finding."""
import json

import pytest
from django.test import Client as HttpClient
from pydantic import ValidationError

from deceptionfield import capture, config, contracts, cowrie

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
FRAMES = [{"t": 0, "k": "o", "d": "Welcome to Ubuntu 24.04 LTS\r\n"}, {"t": 5, "k": "o", "d": "root@web01:~# "},
          {"t": 1400, "k": "i", "d": "uname -a"}, {"t": 1410, "k": "o", "d": "Linux web01 6.8.0-45-generic\r\n"}]


def stream(cast):
    return {"v": 2, "stream": {"bytes_in": 10, "bytes_out": 90, "duration_ms": 1500},
            "session": {"commands": ["uname -a"], "logged_in": True, "cast": cast}}


def get(user, path):
    http = HttpClient()
    http.force_login(user)
    return http.get(path)


def test_the_contract_bounds_the_frames():
    contracts.Detail.model_validate(stream(FRAMES))
    for bad in ([{"t": 9, "k": "o", "d": "a"}, {"t": 1, "k": "o", "d": "b"}],  # Out of order.
                [{"t": 0, "k": "x", "d": "a"}], [{"t": 0, "k": "o", "d": ""}], [{"t": -1, "k": "o", "d": "a"}],
                [{"t": 0, "k": "o", "d": "\x1b[2J"}],  # No escape sequences: a player never interprets them.
                [{"t": 0, "k": "o", "d": "x" * (capture.CAST_TEXT + 1)}]):
        with pytest.raises(ValidationError):
            contracts.Detail.model_validate(stream(bad))
    for long, kept in (([{"t": i, "k": "o", "d": "x" * 200} for i in range(100)], 81),  # 20,000 characters.
                       ([{"t": i, "k": "o", "d": "x"} for i in range(capture.CAST_FRAMES + 1)], capture.CAST_FRAMES)):
        # Cut, not refused: the hit it belongs to must not be lost.
        assert len(contracts.Detail.model_validate(stream(long)).session.cast) == kept
    kept = capture.cast([(0, "o", "a\x1b[31m\x00b"), (5, "q", "dropped"), (9, "i", "")])
    assert kept == [{"t": 0, "k": "o", "d": "a[31mb"}]


def test_the_evidence_shows_the_frames_and_any_reader_downloads_the_cast(tenants):
    finding = make_finding(tenants.sensors["a1"], detail=stream(FRAMES))
    for name in ("boss", "admin_a", "viewer_a"):
        body = get(tenants.users[name], f"{API}/findings/{finding.pk}/evidence").json()
        assert body["session"]["cast"] == FRAMES
    response = get(tenants.users["viewer_a"], f"{API}/findings/{finding.pk}/session.cast")
    assert response.status_code == 200 and response["Content-Type"] == "application/x-asciicast"
    assert response["Content-Disposition"] == f'attachment; filename="finding-{finding.pk}.cast"'
    header, *events = [json.loads(line) for line in response.content.decode().splitlines()]
    assert header["version"] == 2 and header["width"] == 120 and isinstance(header["timestamp"], int)
    assert events == [[0, "o", FRAMES[0]["d"]], [0.005, "o", FRAMES[1]["d"]], [1.4, "i", "uname -a"],
                      [1.4, "o", "uname -a\r\n"], [1.41, "o", FRAMES[3]["d"]]]
    assert get(tenants.users["member_b"], f"{API}/findings/{finding.pk}/session.cast").status_code == 404
    assert HttpClient().get(f"{API}/findings/{finding.pk}/session.cast").status_code == 401


def test_no_cast_is_404_and_a_tampered_one_is_cleaned(tenants):
    plain = make_finding(tenants.sensors["a1"], peer="10.0.0.2", detail=stream([]))
    assert get(tenants.users["boss"], f"{API}/findings/{plain.pk}/session.cast").status_code == 404
    assert get(tenants.users["boss"], f"{API}/findings/{plain.pk}/evidence").json()["session"]["cast"] == []
    # A row written before the contract checked it (or edited in the database) is checked again when read.
    odd = make_finding(tenants.sensors["a1"], peer="10.0.0.3", detail={**stream([]), "session": {"cast": [
        {"t": 30, "k": "o", "d": "later"}, {"t": 10, "k": "o", "d": "\x1b]0;title\x07first"}, {"t": "x"}, "junk"]}})
    cast = get(tenants.users["boss"], f"{API}/findings/{odd.pk}/evidence").json()["session"]["cast"]
    assert cast == [{"t": 10, "k": "o", "d": "]0;titlefirst"}, {"t": 30, "k": "o", "d": "later"}]


def test_the_sync_answer_says_replay_as_the_setting_says(site_with_sensor):
    _, _, token = site_with_sensor

    def answer():
        return HttpClient().post("/wire/sync/", json.dumps({"contract": 1, "backlog": 0, "stored": None, "ack": None,
                                                             "loss": None, "listeners": {}, "reached": {}}),
                                 content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}").json()
    assert answer()["replay"] is True
    config.save("ops", "research.replay", False)
    assert "replay" not in answer()  # An agent then strips the frames before it sends a session.


def test_cowrie_commands_become_typed_frames():
    events = [{"eventid": "cowrie.session.connect", "session": "s", "timestamp": "2026-12-01T12:00:00.000000Z"},
              {"eventid": "cowrie.login.success", "session": "s", "username": "root", "password": "toor",
               "timestamp": "2026-12-01T12:00:01.000000Z"},
              {"eventid": "cowrie.command.input", "session": "s", "input": "cat /etc/passwd",
               "timestamp": "2026-12-01T12:00:02.500000Z"},
              {"eventid": "cowrie.command.input", "session": "s", "input": "AUTH hunter2",
               "timestamp": "2026-12-01T12:00:04.000000Z"},
              {"eventid": "cowrie.command.input", "session": "s", "input": "late", "timestamp": "bogus"}]
    base = {"v": 2, "stream": {"bytes_in": 1, "bytes_out": 1, "duration_ms": 1}}
    kept = cowrie.detail(events, json.loads(json.dumps(base)), research=True, replay=True)["session"]["cast"]
    assert kept == [{"t": 2500, "k": "i", "d": "cat /etc/passwd"}, {"t": 4000, "k": "i", "d": "AUTH [redacted]"}]
    assert "cast" not in cowrie.detail(events, json.loads(json.dumps(base)), research=True)["session"]
    contracts.Detail.model_validate({**base, "session": {"cast": kept}})
