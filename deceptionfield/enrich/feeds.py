"""The open blocklist feeds a source address is checked against, and their parsers.

Each feed is a list of addresses or networks published for anyone to download. Its terms, as read when it was
added, are in `terms` and in docs/enrichment.md; `default` feeds are on unless [enrich] feeds names others.
Spamhaus DROP is off by default: its terms grant no licence and reserve the right to revoke use, so an operator
who accepts them turns it on by naming it.
"""
import bisect
import ipaddress
import json
from dataclasses import dataclass

from .profile import scope

MAX_ENTRIES = 2_000_000


@dataclass(frozen=True)
class Feed:
    id: str
    title: str
    url: str
    category: str  # What a listing says: botnet-c2, attacker, hijacked-network, tor-exit
    refresh_hours: int
    format: str  # lines | spamhaus-json
    terms: str
    default: bool = True


FEEDS = {feed.id: feed for feed in (
    Feed("feodo", "abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "botnet-c2", 1,
         "lines", "CC0 (abuse.ch terms of use, section 3.4)"),
    Feed("tor-exit", "Tor exit nodes", "https://check.torproject.org/torbulkexitlist", "tor-exit", 1, "lines",
         "Published by the Tor Project for anyone to use"),
    Feed("blocklist-de", "blocklist.de attackers", "https://lists.blocklist.de/lists/all.txt", "attacker", 6, "lines",
         "Free download, \"to be used at your own risk\"; no licence stated"),
    Feed("cins", "CINS Army", "https://cinsscore.com/list/ci-badguys.txt", "attacker", 6, "lines",
         "\"Parse and use in any way you see fit\"; no licence stated"),
    Feed("et-compromised", "ET Open compromised hosts", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
         "attacker", 24, "lines", "Proofpoint ET Open; fetched once a day as ET asks; no licence stated"),
    Feed("spamhaus-drop", "Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "hijacked-network", 12,
         "spamhaus-json", "Spamhaus DROP terms: free of charge, no licence granted, use revocable", default=False),
    Feed("spamhaus-drop-v6", "Spamhaus DROPv6", "https://www.spamhaus.org/drop/drop_v6.json", "hijacked-network", 12,
         "spamhaus-json", "Spamhaus DROP terms: free of charge, no licence granted, use revocable", default=False),
)}

DEFAULT = tuple(feed.id for feed in FEEDS.values() if feed.default)
CATEGORIES = ("botnet-c2", "attacker", "hijacked-network", "tor-exit")


def selected(names=None):
    """The feeds [enrich] feeds names (unknown ids are an error), or the default ones."""
    if names is None:
        return [FEEDS[name] for name in DEFAULT]
    unknown = sorted(set(names) - set(FEEDS))
    if unknown:
        raise ValueError(f"Unknown [enrich] feeds: {', '.join(unknown)}")
    return [FEEDS[name] for name in names]


def parse(feed_format, text):
    """The networks a feed lists, as ipaddress networks; lines that are not an address or network are skipped."""
    networks = []
    for line in text.splitlines():
        if feed_format == "spamhaus-json":
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                value = json.loads(line).get("cidr", "")
            except ValueError:
                continue
        else:
            value = line.split("#", 1)[0].split(";", 1)[0].strip().split()[:1]
            value = value[0] if value else ""
        if not value:
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if scope(network.network_address) != "public" or scope(network.broadcast_address) != "public":
            continue  # A feed that lists 10.0.0.0/8 would make every internal host look listed.
        networks.append(network)
        if len(networks) > MAX_ENTRIES:
            raise ValueError("Feed too large")
    return networks


class Index:
    """Membership of addresses in a feed's networks: a set of single addresses and sorted ranges for networks."""

    def __init__(self, networks):
        self.singles = set()
        ranges = {4: [], 6: []}
        for network in networks:
            if network.num_addresses == 1:
                self.singles.add(int(network.network_address) | (network.version << 128))
            else:
                ranges[network.version].append((int(network.network_address), int(network.broadcast_address)))
        self.starts, self.ends = {}, {}
        for version, rows in ranges.items():
            rows.sort()
            merged = []
            for start, end in rows:
                if merged and start <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], end))
                else:
                    merged.append((start, end))
            self.starts[version] = [start for start, _ in merged]
            self.ends[version] = [end for _, end in merged]
        self.size = len(self.singles) + sum(len(v) for v in self.starts.values())

    def __contains__(self, ip):
        value = int(ip)
        if value | (ip.version << 128) in self.singles:
            return True
        starts = self.starts[ip.version]
        at = bisect.bisect_right(starts, value) - 1
        return at >= 0 and value <= self.ends[ip.version][at]
