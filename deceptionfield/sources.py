"""Sources: what is known of a source address, for the console and the API (docs/sources.md).

`profiles(ips)` reads the SourceProfile rows (enrich/) in the shape the API returns.
"""
import ipaddress

from django.conf import settings

from .enrich.data import ATTRIBUTION
from .models import SourceProfile

PTR_STATES = {"none": "off", "wanted": "pending", "done": "done", "failed": "failed"}


def normal(address):
    """The address as stored (GenericIPAddressField's form), or None when `address` is not one."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def out(row):
    built = row.profile or {}
    return {
        "scope": built.get("scope", "public"), "category": built.get("category", "other"),
        "country": built.get("country", ""), "country_name": built.get("country_name", ""),
        "continent": built.get("continent", ""), "region": built.get("region", ""), "city": built.get("city", ""),
        "lat": built.get("lat"), "lon": built.get("lon"),
        "asn": built.get("asn"), "as_org": built.get("as_org", ""), "routed": built.get("routed"),
        "feeds": built.get("feeds", []),
        "ptr": row.ptr, "ptr_confirmed": row.ptr_confirmed,
        "ptr_state": PTR_STATES.get(row.ptr_state, "off") if settings.ENRICH_PTR == "tor" else "off",
        "enriched": row.enriched,
        "attribution": ATTRIBUTION if ("country" in built or "asn" in built) else "",
    }


def profiles(ips):
    """{address: profile out} of the addresses in `ips` that have a profile."""
    wanted = {value for value in (normal(ip) for ip in ips) if value}
    return {row.ip: out(row) for row in SourceProfile.objects.filter(ip__in=wanted)}


def profile(ip):
    found = profiles([ip])
    return next(iter(found.values()), None)
