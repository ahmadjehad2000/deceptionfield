"""Read validated, site-approved local annotations. No plugin code runs in the manager."""
from functools import lru_cache
from ipaddress import ip_address, ip_network
from .models import NetworkLabelSet


class NetworkLabels:
    def __init__(self, rows):
        self.rules = {}
        for network, label in rows:
            prefix = ip_network(network)
            shift = prefix.max_prefixlen - prefix.prefixlen
            self.rules.setdefault(prefix.version, {}).setdefault(shift, {})[int(prefix.network_address) >> shift] = label
        self.shifts = {version: sorted(groups) for version, groups in self.rules.items()}

    def match(self, address):
        peer = ip_address(address)
        for shift in self.shifts.get(peer.version, ()):
            label = self.rules[peer.version][shift].get(int(peer) >> shift)
            if label is not None:
                return label


@lru_cache(maxsize=16)
def compiled(pk, digest):
    return NetworkLabels(NetworkLabelSet.objects.values_list("entries", flat=True).get(pk=pk, digest=digest))


def active_labels(sites):
    return {site: compiled(pk, digest) for site,pk,digest in NetworkLabelSet.objects.filter(
        site_id__in=sites, enabled=True).values_list("site_id", "pk", "digest")}
