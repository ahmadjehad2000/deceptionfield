"""Campaigns: network sources grouped across every client by what they share (docs/campaigns.md). Two sources
belong to one campaign when they spoke with the same client tool (its fingerprint: an SSH HASSH, a TLS or protocol
fingerprint) or tried the same password (its keyed digest; the password itself is never compared). Groups are the
connected parts of that graph over the last `campaigns.days`.

An indicator that many unrelated sources share says nothing (the password "123456", a common scanner library): one
seen from more than `campaigns.max_sources` sources links nothing and is listed as common instead. Sources of
archived clients and observations from detections are left out. For MSSP admins and analysts only: a campaign
spans clients."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta

from django.db.models import Count, Max, Min
from django.utils import timezone

from . import config, credentials
from .models import Incident, Observation
from .rules import SEVERITIES

SOURCES_SHOWN = 50
KINDS = ("tool", "password")
FIELDS = {"tool": "detail__stream__tool_fp", "password": "detail__credential__password_digest"}


class _Groups:
    """Union-find over source addresses."""

    def __init__(self):
        self.parent = {}

    def find(self, item):
        self.parent.setdefault(item, item)
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def _rows(since):
    """[(kind, value, peer, client, hits, first, last)] of every indicator seen since `since`."""
    base = (Observation.objects.filter(observed__gte=since, sensor__site__client__archived=False)
            .exclude(provenance="detection"))
    out = []
    for kind, field in FIELDS.items():
        rows = (base.filter(**{f"{field}__isnull": False}).exclude(**{field: ""})
                .values_list(field, "peer", "sensor__site__client_id")
                .annotate(n=Count("pk"), first=Min("observed"), last=Max("observed")))
        out += [(kind, value, str(peer), client, n, first, last) for value, peer, client, n, first, last in rows
                if isinstance(value, str) and value]
    return out


def find(days=None, min_sources=None, max_sources=None, now=None):
    """The campaigns seen in the last `days`, most clients first, then most sources: each with its id (stable for
    the same indicators), indicators, sources (the busiest SOURCES_SHOWN), clients, first and last seen, hits and
    the highest severity of its sources' incidents. With `common`: the indicators too widely shared to link."""
    days = days or config.value("campaigns.days")
    min_sources = min_sources or config.value("campaigns.min_sources")
    max_sources = max_sources or config.value("campaigns.max_sources")
    now = now or timezone.now()
    rows = _rows(now - timedelta(days=days))
    peers_of = defaultdict(set)
    for kind, value, peer, *_ in rows:
        peers_of[kind, value].add(peer)
    common = {key for key, peers in peers_of.items() if len(peers) > max_sources}
    groups = _Groups()
    for key, peers in peers_of.items():
        if key in common or len(peers) < 2:
            continue
        first, *rest = sorted(peers)
        for peer in rest:
            groups.join(first, peer)
    found = defaultdict(lambda: {"indicators": set(), "sources": defaultdict(int), "clients": set(), "hits": 0,
                                 "first": None, "last": None})
    for kind, value, peer, client, n, first, last in rows:
        if (kind, value) in common or len(peers_of[kind, value]) < 2:
            continue
        item = found[groups.find(peer)]
        item["indicators"].add((kind, value))
        item["sources"][peer] += n
        item["clients"].add(client)
        item["hits"] += n
        item["first"] = first if item["first"] is None else min(item["first"], first)
        item["last"] = last if item["last"] is None else max(item["last"], last)
    tools = credentials.tools()
    out = []
    for item in found.values():
        if len(item["sources"]) < min_sources:
            continue
        indicators = sorted(item["indicators"])
        ident = hashlib.sha256("|".join(f"{k}:{v}" for k, v in indicators).encode()).hexdigest()[:12]
        busiest = sorted(item["sources"].items(), key=lambda pair: (-pair[1], pair[0]))
        out.append({"id": ident, "indicators": [{"kind": k, "value": v, "tool": tools.get(v) if k == "tool" else None}
                                                for k, v in indicators],
                    "sources": [{"ip": ip, "hits": n} for ip, n in busiest[:SOURCES_SHOWN]],
                    "source_count": len(busiest), "clients": sorted(item["clients"]), "hits": item["hits"],
                    "first": item["first"], "last": item["last"], "severity": None})
    _severities(out, now - timedelta(days=days))
    out.sort(key=lambda c: (-len(c["clients"]), -c["source_count"], -c["hits"], c["id"]))
    return {"days": days, "campaigns": out,
            "common": [{"kind": k, "value": v, "sources": len(peers_of[k, v])} for k, v in sorted(common)]}


def _severities(campaigns, since):
    """Each campaign's highest incident severity among its listed sources (one query)."""
    where = {ip: c for c in campaigns for ip in (s["ip"] for s in c["sources"])}
    if not where:
        return
    rows = (Incident.objects.filter(source_kind="peer", source__in=list(where), last_seen__gte=since)
            .values_list("source", "severity"))
    for source, severity in rows:
        campaign = where[source]
        if campaign["severity"] is None or SEVERITIES.index(severity) > SEVERITIES.index(campaign["severity"]):
            campaign["severity"] = severity
