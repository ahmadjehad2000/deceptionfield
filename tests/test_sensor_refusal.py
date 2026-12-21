"""The sensor says when the manager refuses its key, once, and when it is accepted again (VER-003: after a restore on
a new host the bundled sensor went dark without a word)."""
import asyncio

import httpx

from deceptionfield import sensor as sensor_module


def test_a_refused_key_is_logged_once_and_its_end_too(tmp_path, monkeypatch, capsys):
    (tmp_path / "sensor.key").write_text("k", "ascii")
    answers = iter([403, 403, 403, 200, 200])
    calls = []

    def handler(request):
        if request.url.path != "/wire/sync/":
            return httpx.Response(404)
        calls.append(request.url.path)
        code = next(answers, None)
        if code is None:
            raise asyncio.CancelledError
        return httpx.Response(code, json={} if code == 200 else {"detail": "Forbidden"})

    real = httpx.AsyncClient
    monkeypatch.setattr(sensor_module.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    engine = sensor_module.Engine({"spool": "spool.db", "manager": "http://manager.invalid", "interval": 0.01,
                                   "credential_file": "sensor.key"}, tmp_path)
    try:
        asyncio.run(engine.loop())
    except asyncio.CancelledError:
        pass
    err = capsys.readouterr().err
    assert len(calls) == 6
    assert err.count("the manager refused this sensor's key (HTTP 403)") == 1
    assert err.count("the manager accepts this sensor's key again") == 1
    assert err.index("refused") < err.index("accepts")
