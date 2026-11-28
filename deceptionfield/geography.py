"""Offline country lookup for observed socket peers. No request leaves the manager."""
import json
from functools import lru_cache
from django.conf import settings
from ipaddress import ip_address, ip_network
from pathlib import Path

DATA = Path(__file__).with_name("data")
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
SPECIAL = {"private": "Private network", "reserved": "Special-use address", "unknown": "Country unresolved"}


def dataset():
    config = settings.CONFIG.get("country_database", {})
    if config:
        return settings.CONFIG_PATH.parent / config["directory"], config.get("date", "Date unavailable")
    return DATA, "November 2026"


@lru_cache(maxsize=4)
def ranges(directory, version):
    try:
        data = (directory / f"country-v{version}.bin").read_bytes()
        stride = 6 if version == 4 else 18
        return data if data and len(data) % stride == 0 else None
    except OSError:
        return None


@lru_cache(maxsize=1)
def world():
    return json.loads((DATA / "world.json").read_text("utf-8"))


def country(peer):
    return resolve(peer, dataset()[0])


@lru_cache(maxsize=16384)
def resolve(peer, directory):
    addr = ip_address(peer)
    if any(addr in network for network in PRIVATE):
        return "private"
    if not addr.is_global or addr.is_multicast:
        return "reserved"
    width = len(addr.packed)
    stride = width + 2
    table = ranges(directory, addr.version)
    if table is None:
        return "unknown"
    low, high = 0, len(table) // stride
    while low < high:
        mid = (low + high) // 2
        offset = mid * stride
        if table[offset:offset + width] < addr.packed:
            low = mid + 1
        else:
            high = mid
    offset = low * stride + width
    code = table[offset:offset + 2].decode("ascii")
    return code if code and code != "ZZ" else "unknown"
