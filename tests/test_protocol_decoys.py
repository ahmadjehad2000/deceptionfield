"""The Docker sensor serves protocol decoys through the Go agent's engine (sensor.Decoys, `deceptionfield-agent
decoys`): one implementation for both. Built from source here, so it needs Go."""
import asyncio
import json
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from deceptionfield import sensor as sensor_module
from deceptionfield.contracts import Event

GO = shutil.which("go")
REPO = Path(__file__).resolve().parent.parent
pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(GO is None, reason="go is not on PATH")]


@pytest.fixture(scope="module")
def engine_binary(tmp_path_factory):
    out = tmp_path_factory.mktemp("decoys") / "deceptionfield-agent"
    result = subprocess.run([GO, "build", "-o", str(out), "./cmd/deceptionfield-agent"], cwd=REPO / "agent",
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert result.returncode == 0, result.stderr
    return out


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def talk(port, data):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    answer = b""
    try:
        while chunk := await asyncio.wait_for(reader.read(4096), 2):
            answer += chunk
    except asyncio.TimeoutError:
        pass
    writer.close()
    return answer


def test_the_sensor_serves_protocol_decoys_through_the_agent_engine(engine_binary, tmp_path):
    ftp, redis, web = free_port(), free_port(), free_port()
    manifest = {"schema_version": 1, "site": "north", "sensor": "build", "assets": {"doc": "x"}, "placements": [
        {"id": "p", "listener": "web", "asset": "doc", "title": "Doc", "audience": "restricted", "owner": "o",
         "path": "/doc"}],
        "listeners": [{"id": "ftp", "protocol": "ftp", "port": ftp}, {"id": "redis", "protocol": "redis", "port": redis},
                      {"id": "web", "protocol": "http", "port": web}]}

    async def run(level):
        engine = sensor_module.Engine({"spool": f"{level}.db", "decoy_engine": str(engine_binary)}, tmp_path)
        await engine.reconcile({"manifest": manifest, "revision": 4, "detail": 2, "capture": level})
        try:
            states = engine.states
            assert all(states[key]["ready"] for key in ("ftp", "redis", "web")), states
            assert b"530" in await talk(ftp, b"USER root\r\nPASS Hunter2!\r\nQUIT\r\n") or level == "research"
            answer = await talk(redis, b"AUTH s3cret\r\nQUIT\r\n")
            assert answer.startswith(b"+OK" if level == "research" else b"-WRONGPASS"), answer
            for _ in range(50):
                if engine.spool.db.execute("SELECT count(*) FROM pending").fetchone()[0] >= 2:
                    break
                await asyncio.sleep(0.1)
            await engine.reconcile({"manifest": None, "revision": 4})
        finally:
            for name in list(engine.running):
                await engine.stop(name)
            if engine.decoys:
                await engine.decoys.close()
        return [json.loads(row[0]) for row in engine.spool.db.execute("SELECT body FROM pending ORDER BY rowid")]

    standard = [Event.model_validate(row) for row in asyncio.run(run("standard"))]
    assert {e.listener for e in standard} == {"ftp", "redis"} and all(e.detail.v == 2 for e in standard)
    ftp_event = next(e for e in standard if e.listener == "ftp")
    assert ftp_event.detail.credential.username == "root" and ftp_event.detail.credential.password is None
    research = [Event.model_validate(row) for row in asyncio.run(run("research"))]
    assert next(e for e in research if e.listener == "ftp").detail.credential.password == "Hunter2!"


def test_without_an_engine_the_sensor_says_the_protocol_is_not_supported(tmp_path, monkeypatch):
    monkeypatch.setattr(sensor_module, "decoy_engine", lambda config: None)
    manifest = {"schema_version": 1, "site": "north", "sensor": "build", "assets": {}, "placements": [],
                "listeners": [{"id": "smb", "protocol": "smb", "port": free_port()}]}

    async def run():
        engine = sensor_module.Engine({"spool": "s.db"}, tmp_path)
        await engine.reconcile({"manifest": manifest, "revision": 1})
        return engine.states

    assert asyncio.run(run()) == {"smb": {"ready": False, "actual": None, "port": None,
                                          "reason": "Protocol not supported by sensor"}}


def test_the_sensor_passes_its_persona_to_the_engine_and_reports_what_it_drew(engine_binary, tmp_path):
    port = free_port()
    manifest = {"schema_version": 1, "site": "north", "sensor": "build", "assets": {}, "placements": [],
                "listeners": [{"id": "ftp", "protocol": "ftp", "port": port}]}

    async def run(seed):
        engine = sensor_module.Engine({"spool": f"{seed}.db", "decoy_engine": str(engine_binary)}, tmp_path)
        await engine.reconcile({"manifest": manifest, "revision": 1, "detail": 2, "capture": "standard",
                                "persona": {"seed": seed, "domain": "ACME"}})
        try:
            greeting = await talk(port, b"QUIT\r\n")
        finally:
            await engine.decoys.close()
        return engine.persona_summary, greeting

    first, greeting = asyncio.run(run("seed-one"))
    assert first["domain"] == "ACME" and greeting.startswith(b"220 (vsFTPd 3.0.")
    assert asyncio.run(run("seed-one"))[0] == first  # The same seed draws the same persona.
    assert any(asyncio.run(run(f"seed-{n}"))[0] != first for n in range(2, 6))
