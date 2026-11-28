"""Deliver retained native web observations using the host-side sensor identity."""
import ssl
import tomllib

import httpx
from deceptionfield.contracts import Event
from deceptionfield.sensor import collector_urls
from deceptionfield.sensor_identity import runtime_key


async def submit_web(config_path, sensor, events):
    verified = [Event.model_validate(row) for row in events]
    expected = [str(e.id) for e in verified]
    if not (1 <= len(expected) <= 25) or len(set(expected)) != len(expected):
        raise ValueError("Invalid web observation batch")
    cfg = tomllib.loads(config_path.read_text("utf-8"))
    origin = collector_urls(cfg)[0]
    ca = cfg.get("manager_ca_file")
    tls = ssl.create_default_context(cafile=config_path.parent / ca if ca else None)
    async with httpx.AsyncClient(verify=tls, trust_env=False, follow_redirects=False, timeout=5) as client:
        token = await runtime_key(client, origin, config_path.parent / cfg["credential_file"])
        headers = {"Authorization": "Bearer " + token}
        identity = await client.post(origin + "/wire/identity/", headers=headers)
        identity.raise_for_status()
        if identity.json().get("sensor") != sensor:
            raise ValueError("Web observations belong to a different sensor")
        reply = await client.post(origin + "/wire/events/", headers=headers, json={"events": events})
        reply.raise_for_status()
        if reply.json().get("accepted") != expected:
            raise ValueError("Collector did not acknowledge the exact web observations")
