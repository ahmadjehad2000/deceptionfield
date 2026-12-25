"""Country data and blocklists for a manager without internet (docs/enrichment.md, "Without internet").

`fetch` downloads them into a folder on any machine that has internet; it needs no configuration and no database.
`load` puts such a folder's files where the enrich worker keeps its own, each only after it was read and its checksum
matched, the list of them last. The worker notices within seconds and looks every source up again."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import feeds as feedlist
from .data import Ranges, Store, refresh
from .mmdb import MalformedDatabase, Reader

NAMES = {"geo": "geo.mmdb", "asn": "asn.mmdb", "ip2asn": "ip2asn.tsv.gz"}


def _file(name: str) -> str:
    return NAMES.get(name) or f"feeds/{name.removeprefix('feed:')}.txt"


def fetch(folder, geo="city", feeds=None, client=None) -> list[tuple[str, str]]:
    """Download everything into `folder`: [(name, "" or what went wrong)]. ValueError when the countries did not come:
    without them there is nothing worth carrying over."""
    store = Store(folder)
    store.dir.mkdir(parents=True, exist_ok=True)
    refresh(store, geo=geo, feed_ids=feeds, client=client)
    state = store.state()
    rows = [(name, "" if store.path(_file(name)).exists() and not entry.get("error") else entry.get("error") or "Nothing came")
            for name, entry in sorted(state.items())]
    if not store.path(NAMES["geo"]).exists():
        raise ValueError(f"The country data could not be downloaded: {state.get('geo', {}).get('error') or 'nothing came'}")
    return rows


def _check(name: str, path: Path) -> None:
    if name in ("geo", "asn"):
        Reader(path).close()
    elif name == "ip2asn":
        if not Ranges.load(path).size:
            raise ValueError("no ranges in it")
    else:
        feed = feedlist.FEEDS.get(name.removeprefix("feed:"))
        if feed is None:
            raise ValueError("not a feed of this version")
        feedlist.parse(feed.format, path.read_text(encoding="utf-8", errors="replace"))


def load(folder, target) -> list[str]:
    """Take what `fetch` left in `folder` into the worker's folder `target`; the names taken. ValueError, with nothing
    changed, for a folder that is not one, or a file that is damaged or was only half copied."""
    source, store = Store(folder), Store(target)
    entries = {name: entry for name, entry in source.state().items()
               if isinstance(entry, dict) and entry.get("sha256") and source.path(_file(name)).is_file()}
    if "geo" not in entries:
        raise ValueError(f"{folder} holds no country data: make it with `enrich fetch FOLDER` and copy the whole folder")
    for name in entries:
        path = source.path(_file(name))
        try:
            if hashlib.sha256(path.read_bytes()).hexdigest() != entries[name]["sha256"]:
                raise ValueError("its checksum is wrong: copy it again")
            _check(name, path)
        except (OSError, EOFError, ValueError, MalformedDatabase) as error:
            raise ValueError(f"{path.name}: {error}") from None
    for name in entries:
        goal = store.path(_file(name))
        goal.parent.mkdir(parents=True, exist_ok=True)
        part = goal.with_name(goal.name + ".part")
        part.write_bytes(source.path(_file(name)).read_bytes())
        os.replace(part, goal)
    store.save({**store.state(), **json.loads(json.dumps(entries))})
    return sorted(entries)
