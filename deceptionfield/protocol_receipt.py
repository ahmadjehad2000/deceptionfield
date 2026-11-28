"""Deliver a retained, bounded protocol projection using the enrolled sensor identity."""
import argparse
import asyncio
from pathlib import Path
import ssl
import tomllib
from typing import Literal

import httpx
from pydantic import Field

from .contracts import CAPABILITIES, Contract, Event, Name
from .sensor import collector_urls
from .sensor_identity import runtime_key


class Capture(Contract):
    profile: Literal["smb-records/1", "ssh-records/1"]
    sensor: Name
    events: list[Event] = Field(min_length=1, max_length=100)


async def submit(config_path, capture_path):
    with capture_path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Capture exceeds 64 KiB")
    capture = Capture.model_validate_json(raw)
    protocol = "smb" if capture.profile == "smb-records/1" else "ssh-shell"
    if len({e.id for e in capture.events}) != len(capture.events) or any(
            e.action not in CAPABILITIES[protocol] or e.check_digest or e.transport_revision
            or bool(e.lineage) != (protocol == "ssh-shell") for e in capture.events):
        raise ValueError("Capture is outside the external protocol contract")
    cfg = tomllib.loads(config_path.read_text("utf-8"))
    origin = collector_urls(cfg)[0]
    ca_file = cfg.get("manager_ca_file")
    tls = ssl.create_default_context(cafile=config_path.parent / ca_file if ca_file else None)
    async with httpx.AsyncClient(timeout=5, trust_env=False, verify=tls, follow_redirects=False) as client:
        token = await runtime_key(client, origin, config_path.parent / cfg["credential_file"])
        headers = {"Authorization": "Bearer " + token}
        identity = await client.post(origin + "/wire/identity/", headers=headers)
        identity.raise_for_status()
        if identity.json().get("sensor") != capture.sensor:
            raise ValueError("Capture belongs to a different sensor")
        payload = {"events": [event.model_dump(mode="json", exclude_none=True) for event in capture.events]}
        result = await client.post(origin + "/wire/events/", headers=headers, json=payload)
        result.raise_for_status()
        ids = [str(event.id) for event in capture.events]
        if result.json().get("accepted") != ids:
            raise ValueError("Collector receipt does not match the capture")
        return ids


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    print(f"Manager accepted {len(asyncio.run(submit(args.config, args.capture)))} observation IDs.")
