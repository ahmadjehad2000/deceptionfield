"""Who each sensor's decoys say they are (docs/fingerprinting.md).

The agent draws a persona (an OS, the versions of its services, host names, an uptime, a last sign-in) from a seed,
with tables of real releases (agent/internal/listener/persona.go). The manager sends each sensor its seed and the
client's NetBIOS domain in every sync answer:
- the seed is keyed with the manager's secret, the client's `persona_seed` and the sensor, so it differs per sensor,
  cannot be worked out from outside, and changes when an admin rerolls the client's personas;
- the domain is the client's `persona_domain`, else one made from the client's name, else a common one.
The agent reports what it drew (`Report.persona`); the console shows that, not a copy of the tables.
"""
import hashlib
import hmac
import re
import secrets

from django.conf import settings

DOMAIN_MAX = 15  # A NetBIOS name.
GENERIC = frozenset({"DEFAULT", "CLIENT", "CUSTOMER"})  # Placeholders for a name; as a domain they give a decoy away.
WORDS = ("CORP", "AD", "HQ", "INTRA", "LAN", "OFFICE", "INTERNAL")  # persona.go: domainWords
SUMMARY_KEYS = ("os", "kernel", "domain", "host", "linux_host", "ssh", "http", "mysql", "postgres", "redis")


def new_seed() -> str:
    return secrets.token_hex(8)


def netbios(text: str) -> str:
    """`text` as a NetBIOS domain: upper-case letters, digits and hyphens, at most 15 characters; "" when none."""
    return re.sub(r"[^A-Z0-9-]", "", (text or "").upper())[:DOMAIN_MAX].strip("-")


def from_name(name: str, skip=frozenset()) -> str:
    """The first word of a client's name that makes a domain and is not one to `skip`; "" when none does."""
    for word in re.split(r"[\s,.&/]+", name or ""):
        if len(found := netbios(word)) >= 2 and found not in skip:
            return found
    return ""


def domain_of(client) -> str:
    """The client's NetBIOS domain: the one set for it, else the first word of its name that says something, else one
    of WORDS, the same for all its sensors. No company's domain is called DEFAULT, which is what the first client's
    own name gave."""
    if client.persona_domain:
        return client.persona_domain
    if name := from_name(client.name, GENERIC):
        return name
    key = hashlib.sha256(b"deceptionfield.persona.domain:" + settings.SECRET_KEY.encode()).digest()
    return WORDS[hmac.new(key, f"{client.pk}:{client.persona_seed}".encode(), hashlib.sha256).digest()[0] % len(WORDS)]


def seed_for(sensor) -> dict:
    """What a sensor's sync answer carries: {"seed", "domain"}."""
    client = sensor.site.client
    key = hashlib.sha256(b"deceptionfield.persona:" + settings.SECRET_KEY.encode()).digest()
    seed = hmac.new(key, f"{client.persona_seed}:{sensor.pk}".encode(), hashlib.sha256).hexdigest()[:32]
    return {"seed": seed, "domain": domain_of(client)}


def reported(sensor) -> dict | None:
    """What the sensor said its decoys drew, as its last report had it; None before it reports one."""
    found = (sensor.report or {}).get("persona")
    if not isinstance(found, dict):
        return None
    return {key: str(found[key])[:120] for key in SUMMARY_KEYS if isinstance(found.get(key), str)}
