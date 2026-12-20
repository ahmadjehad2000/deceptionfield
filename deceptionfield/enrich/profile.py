"""What open data says of one source address: profile.build(ip, dataset) -> the SourceProfile.profile dict.

{
  "v": 1,
  "scope": "public" | "private" | "reserved",
  "routed": bool | None,                  # IPtoASN: False for a range announced by no one
  "country": "DE", "country_name": "Germany", "continent": "EU", "region": "...", "city": "...",
  "lat": 52.5, "lon": 13.4,               # only with City Lite, rounded to 0.1 degree
  "asn": 60729, "as_org": "...",
  "category": "tor-exit" | "hosting" | "other" | "internal",
  "feeds": [{"id": "cins", "title": "CINS Army", "category": "attacker"}],
  "listed": true,                        # on a feed other than the Tor exit list
}

A private address (RFC 1918, ULA, CGNAT, link-local) gets scope "private", category "internal" and nothing else:
open data has nothing to say of it, and which host it is depends on the client (sources.internal answers that,
per client, from what that client's agents report).
"""
import ipaddress

VERSION = 1

# AS organisation names that mean hosting, cloud or a data centre: a source there is a rented server, a VPN exit
# or a proxy far more often than a person at home. Matched as lower-case substrings.
HOSTING = (
    "hosting", "host ", "hostin", "cloud", "datacenter", "data center", "datacentre", "data centre", "server",
    "vps", "colo", "dedicated", "amazon", "aws", "google llc", "microsoft", "azure", "digitalocean", "ovh",
    "hetzner", "linode", "akamai", "vultr", "choopa", "contabo", "alibaba", "tencent", "oracle", "leaseweb",
    "m247", "scaleway", "online s.a.s", "ionos", "hostinger", "kamatera", "upcloud", "g-core", "gcore",
    "cloudflare", "fastly", "datacamp", "packethub", "psychz", "quadranet", "colocrossing", "frantech",
    "buyvm", "servers.com", "selectel", "timeweb", "aeza", "stark industries", "pq hosting", "worldstream",
    "serverion", "hivelocity", "ponynet", "tzulo", "zenlayer", "ucloud", "huawei cloud", "baidu", "kingsoft",
)


# The address space of an organisation's own networks: RFC 1918, shared CGNAT space, link-local and IPv6 ULA.
# Anything else that is not globally routed (loopback, documentation, multicast, "this network") is reserved.
PRIVATE = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


def scope(ip):
    """public, private (the organisation's own space) or reserved (never a real source on the internet)."""
    ip = ipaddress.ip_address(ip)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip.version == net.version and ip in net for net in PRIVATE):
        return "private"
    if not ip.is_global or ip.is_multicast:
        return "reserved"
    return "public"


def _name(names):
    if isinstance(names, dict):
        return str(names.get("en", ""))[:80]
    return ""


def build(address, dataset):
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    where = scope(ip)
    profile = {"v": VERSION, "scope": where, "feeds": [], "listed": False}
    if where != "public":
        profile["category"] = "internal" if where == "private" else "other"
        return profile
    if dataset.geo:
        record = dataset.geo.lookup(ip) or {}
        country = record.get("country") or {}
        if country.get("iso_code"):
            profile["country"] = str(country["iso_code"])[:2]
            profile["country_name"] = _name(country.get("names"))
        continent = (record.get("continent") or {}).get("code")
        if continent:
            profile["continent"] = str(continent)[:2]
        subdivisions = record.get("subdivisions") or []
        if subdivisions:
            profile["region"] = _name(subdivisions[0].get("names"))
        city = _name((record.get("city") or {}).get("names"))
        if city:
            profile["city"] = city
        location = record.get("location") or {}
        if isinstance(location.get("latitude"), float) and isinstance(location.get("longitude"), float):
            profile["lat"] = round(location["latitude"], 1)
            profile["lon"] = round(location["longitude"], 1)
    if dataset.asn:
        record = dataset.asn.lookup(ip) or {}
        if record.get("autonomous_system_number"):
            profile["asn"] = int(record["autonomous_system_number"])
            profile["as_org"] = str(record.get("autonomous_system_organization", ""))[:120]
    if dataset.ranges:
        row = dataset.ranges.lookup(ip)
        if row is None or row[0] == 0:
            profile["routed"] = False
        else:
            profile["routed"] = True
            profile.setdefault("asn", row[0])
            profile.setdefault("as_org", row[2])
            if row[1] and "country" not in profile:
                profile["country"] = row[1]
    for feed_id, (feed, index) in sorted(dataset.feeds.items()):
        if ip in index:
            profile["feeds"].append({"id": feed.id, "title": feed.title, "category": feed.category})
    # Listed: on a list of addresses that did harm. The Tor exit list only says what kind of network it is.
    profile["listed"] = any(hit["category"] != "tor-exit" for hit in profile["feeds"])
    organisation = profile.get("as_org", "").lower()
    if any(hit["category"] == "tor-exit" for hit in profile["feeds"]):
        profile["category"] = "tor-exit"
    elif organisation and any(word in organisation for word in HOSTING):
        profile["category"] = "hosting"
    else:
        profile["category"] = "other"
    return profile
