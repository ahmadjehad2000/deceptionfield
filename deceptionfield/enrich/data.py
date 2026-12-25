"""The open data the enrich worker keeps in [enrich] data_dir, how it is refreshed, and how it is loaded.

- geo.mmdb: DB-IP IP to City Lite (or Country Lite with [enrich] geo = "country"), CC BY 4.0, monthly.
- asn.mmdb: DB-IP IP to ASN Lite, CC BY 4.0, monthly.
- ip2asn.tsv.gz: IPtoASN's combined table (PDDL 1.0): which ranges are routed at all, and a second ASN source.
- feeds/<id>.txt: each selected feed of feeds.FEEDS, as published.

A download is written beside its file, checked (an mmdb must open, a feed must parse), then moved over it, so a
bad or partial download never replaces a good file. state.json records when each was fetched and its SHA-256;
`Dataset.version` changes whenever any file does, which is when profiles are rebuilt.
"""
import array
import bisect
import gzip
import hashlib
import ipaddress
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import feeds as feedlist
from .mmdb import MalformedDatabase, Reader

log = logging.getLogger(__name__)

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
IP2ASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
MAX_DOWNLOAD = {"geo": 160 * 1024 * 1024, "asn": 64 * 1024 * 1024, "ip2asn": 64 * 1024 * 1024}
FEED_MAX = 32 * 1024 * 1024
DATABASE_REFRESH = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)  # After a failed download.
TIMEOUT = httpx.Timeout(60.0, connect=15.0)
USER_AGENT = "deceptionfield-enrich"
ATTRIBUTION = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"


def months(now):
    """This month and the one before, newest first: a new month's file is published a day or two in."""
    first = now.replace(day=1)
    previous = (first - timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), previous.strftime("%Y-%m")]


class Store:
    """The data directory and its state.json."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.state_path = self.dir / "state.json"

    def state(self):
        try:
            return json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            return {}

    def save(self, state):
        self.dir.mkdir(parents=True, exist_ok=True)
        temp = self.state_path.with_suffix(".tmp")
        temp.write_text(json.dumps(state, indent=1, sort_keys=True))
        os.replace(temp, self.state_path)

    def path(self, name):
        return self.dir / name


def _download(client, url, limit, headers=None):
    """The body of `url` (None when not modified), at most `limit` bytes; httpx errors and HTTP errors raise."""
    with client.stream("GET", url, headers=headers or {}) as response:
        if response.status_code == 304:
            return None, response.headers
        response.raise_for_status()
        chunks, size = [], 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > limit:
                raise ValueError(f"{url} is larger than {limit} bytes")
            chunks.append(chunk)
        return b"".join(chunks), response.headers


def _due(entry, now, period):
    if not entry:
        return True
    checked = datetime.fromisoformat(entry.get("checked", "1970-01-01T00:00:00+00:00"))
    return now - checked >= (RETRY_AFTER if entry.get("error") else period)


def _replace(store, name, data):
    temp = store.path(name + ".part")
    temp.parent.mkdir(parents=True, exist_ok=True)
    temp.write_bytes(data)
    return temp


def refresh(store, now=None, client=None, geo="city", feed_ids=None):
    """Download whatever is due; returns the names of the files that changed. Errors are kept in state.json
    (shown on the enrichment status) and the previous file stays in use."""
    now = now or datetime.now(timezone.utc)
    own = client is None
    client = client or httpx.Client(timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, follow_redirects=True)
    state = store.state()
    known = dict(state)
    changed = []
    try:
        for name, kind in (("geo", f"{geo}"), ("asn", "asn")):
            entry = state.get(name, {})
            if not _due(entry, now, DATABASE_REFRESH):
                continue
            entry = dict(entry, checked=now.isoformat(), error="")
            for month in months(now):
                url = DBIP_URL.format(kind=kind, month=month)
                if entry.get("url") == url and store.path(f"{name}.mmdb").exists():
                    break  # Already the newest published.
                try:
                    body, _ = _download(client, url, MAX_DOWNLOAD[name])
                except httpx.HTTPStatusError as error:
                    if error.response.status_code == 404:
                        continue  # Not published yet: try the month before.
                    entry["error"] = f"HTTP {error.response.status_code}"
                    break
                except (httpx.HTTPError, ValueError) as error:
                    entry["error"] = str(error)[:200]
                    break
                try:
                    raw = gzip.decompress(body)
                    temp = _replace(store, f"{name}.mmdb", raw)
                    Reader(temp).close()
                except (OSError, EOFError, MalformedDatabase) as error:
                    store.path(f"{name}.mmdb.part").unlink(missing_ok=True)
                    entry["error"] = f"Not a valid database: {error}"[:200]
                    break
                os.replace(temp, store.path(f"{name}.mmdb"))
                entry.update(url=url, fetched=now.isoformat(), sha256=hashlib.sha256(raw).hexdigest(), kind=kind)
                changed.append(name)
                break
            else:
                if not store.path(f"{name}.mmdb").exists():
                    entry["error"] = "Not published for this month or the one before"
            state[name] = entry

        entry = state.get("ip2asn", {})
        if _due(entry, now, DATABASE_REFRESH):
            entry = dict(entry, checked=now.isoformat(), error="")
            headers = {"If-Modified-Since": entry["modified"]} if entry.get("modified") and store.path(
                "ip2asn.tsv.gz").exists() else {}
            try:
                body, answer = _download(client, IP2ASN_URL, MAX_DOWNLOAD["ip2asn"], headers)
                if body is not None:
                    rows = Ranges.parse(gzip.decompress(body).decode("utf-8", "replace"))
                    if not rows.size:
                        raise ValueError("No ranges")
                    os.replace(_replace(store, "ip2asn.tsv.gz", body), store.path("ip2asn.tsv.gz"))
                    entry.update(fetched=now.isoformat(), sha256=hashlib.sha256(body).hexdigest(),
                                 modified=answer.get("Last-Modified", ""))
                    changed.append("ip2asn")
            except (httpx.HTTPError, ValueError, OSError, EOFError) as error:
                entry["error"] = str(error)[:200]
            state["ip2asn"] = entry

        for feed in feedlist.selected(feed_ids):
            key = f"feed:{feed.id}"
            entry = state.get(key, {})
            if not _due(entry, now, timedelta(hours=feed.refresh_hours)):
                continue
            entry = dict(entry, checked=now.isoformat(), error="")
            path = store.path(f"feeds/{feed.id}.txt")
            headers = {"If-None-Match": entry["etag"]} if entry.get("etag") and path.exists() else {}
            try:
                body, answer = _download(client, feed.url, FEED_MAX, headers)
                if body is not None:
                    text = body.decode("utf-8", "replace")
                    networks = feedlist.parse(feed.format, text)
                    digest = hashlib.sha256(body).hexdigest()
                    if digest != entry.get("sha256"):
                        os.replace(_replace(store, f"feeds/{feed.id}.txt", body), path)
                        changed.append(key)
                    entry.update(fetched=now.isoformat(), sha256=digest, entries=len(networks),
                                 etag=answer.get("ETag", ""))
            except (httpx.HTTPError, ValueError, OSError) as error:
                entry["error"] = str(error)[:200]
            state[key] = entry
    finally:
        if own:
            client.close()
        # Somebody may have put newer files in meanwhile (byhand.load): what they brought stays.
        latest = store.state()
        store.save({**latest, **{name: entry for name, entry in state.items() if entry is not known.get(name)
                                 and latest.get(name, {}).get("fetched", "") <= entry.get("fetched", "")}})
    return changed


class Ranges:
    """IPtoASN's table: routed ranges with their ASN, registration country and AS description, kept compact."""

    def __init__(self):
        self.starts = {4: array.array("Q"), 6: []}
        self.ends = {4: array.array("Q"), 6: []}
        self.rows = {4: array.array("L"), 6: array.array("L")}
        self.values = []  # (asn, country, description), shared by every range that has them
        self.size = 0

    @classmethod
    def parse(cls, lines):
        """From the table's text, or any iterable of its lines."""
        if isinstance(lines, str):
            lines = lines.splitlines()
        table = cls()
        seen = {}
        for line in lines:
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            try:
                start, end = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1])
                asn = int(parts[2])
            except ValueError:
                continue
            if start.version != end.version:
                continue
            value = (asn, parts[3][:2] if parts[3] != "None" else "", parts[4].rstrip("\r\n")[:120])
            index = seen.get(value)
            if index is None:
                index = seen[value] = len(table.values)
                table.values.append(value)
            table.starts[start.version].append(int(start))
            table.ends[start.version].append(int(end))
            table.rows[start.version].append(index)
            table.size += 1
        for version in (4, 6):
            starts = table.starts[version]
            if any(starts[i] > starts[i + 1] for i in range(len(starts) - 1)):  # The published table is sorted.
                order = sorted(range(len(starts)), key=starts.__getitem__)
                for name in ("starts", "ends", "rows"):
                    column = getattr(table, name)[version]
                    values = [column[i] for i in order]
                    getattr(table, name)[version] = type(column)(column.typecode, values) if isinstance(
                        column, array.array) else values
        return table

    @classmethod
    def load(cls, path):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
            return cls.parse(handle)

    def lookup(self, ip):
        """(asn, country, description) of the range holding `ip`; asn 0 is "Not routed". None when absent."""
        starts = self.starts[ip.version]
        value = int(ip)
        at = bisect.bisect_right(starts, value) - 1
        if at < 0 or value > self.ends[ip.version][at]:
            return None
        return self.values[self.rows[ip.version][at]]


class Dataset:
    """Everything profile.build reads, loaded from a Store. Missing files leave their part out."""

    def __init__(self, geo=None, asn=None, ranges=None, feeds=None, version="", attribution=""):
        self.geo, self.asn, self.ranges = geo, asn, ranges
        self.feeds = feeds or {}  # feed id -> (Feed, feeds.Index)
        self.version = version
        self.attribution = attribution

    @classmethod
    def load(cls, store, feed_ids=None):
        state = store.state()

        def reader(name):
            path = store.path(f"{name}.mmdb")
            if not path.exists():
                return None
            try:
                return Reader(path)
            except (OSError, MalformedDatabase) as error:
                log.warning("enrich: %s unreadable: %s", path, error)
                return None

        ranges = None
        if store.path("ip2asn.tsv.gz").exists():
            try:
                ranges = Ranges.load(store.path("ip2asn.tsv.gz"))
            except (OSError, EOFError) as error:
                log.warning("enrich: ip2asn unreadable: %s", error)
        indexes = {}
        for feed in feedlist.selected(feed_ids):
            path = store.path(f"feeds/{feed.id}.txt")
            if path.exists():
                try:
                    indexes[feed.id] = (feed, feedlist.Index(
                        feedlist.parse(feed.format, path.read_text(encoding="utf-8", errors="replace"))))
                except (OSError, ValueError) as error:
                    log.warning("enrich: feed %s unreadable: %s", feed.id, error)
        geo, asn = reader("geo"), reader("asn")
        parts = sorted(f"{key}={entry.get('sha256', '')}" for key, entry in state.items()
                       if key in ("geo", "asn", "ip2asn") or key.removeprefix("feed:") in indexes)
        version = hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]
        return cls(geo, asn, ranges, indexes, version, ATTRIBUTION if geo or asn else "")

    def close(self):
        for reader in (self.geo, self.asn):
            if reader:
                reader.close()
