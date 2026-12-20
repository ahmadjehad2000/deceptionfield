"""Breadcrumbs: credential files planted on endpoints that lead an intruder to a protocol decoy.

A breadcrumb is a decoy file of the client's plan (an endpoint item with a `breadcrumb` block) in a format the
tools intruders run look for: a FileZilla site list, a MySQL client file, a CIFS credentials file, git's stored
credentials, an application's environment file. It names a decoy (a sensor or agent listener's host and port) and
an account, and holds a password that is different on every host it is placed on: the item's text carries
MARKER where the password goes, and the manifest of each sensor gets its own password (`text_for`).

When that password reaches a decoy (in clear, as a challenge-response, or as a standard sensor's digest), the
manager matches it (credentials.store, services.honey_passwords) and the finding is `breadcrumb-followed`, critical,
with the match `breadcrumb:<item>:<sensor>`: the sensor named is the host the file was read on, which is therefore
compromised. The password itself is never stored: it is derived from the manager's secret whenever it is needed.
"""
import base64
import hashlib
import hmac
import re
import secrets

from django.conf import settings

MARKER = "@@BREADCRUMB_PASSWORD@@"
MARKER_B64 = "@@BREADCRUMB_PASSWORD_B64@@"
ITEM = "bc-"  # What a breadcrumb item's id starts with.
LABEL = "breadcrumb:"
HOST = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
                  r"|^\d{1,3}(\.\d{1,3}){3}$")
USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}$")
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

# kind: (title, file name, the protocol of the decoy it leads to, default port, default user)
KINDS = {
    "filezilla": ("FileZilla site manager", "sitemanager.xml", "ftp", 21, "svc-ftp-backup"),
    "mysql": ("MySQL client options", "my.cnf", "mysql", 3306, "app_reporting"),
    "smb": ("File share credentials", "backup-share.cred", "smb", 445, "svc-backup"),
    "git": ("Git stored credentials", "git-credentials", "http", 80, "deploy-bot"),
    "redis": ("Application environment", "app.env", "redis", 6379, ""),
}


def _template(kind, target, port, user):
    if kind == "filezilla":
        return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>
<FileZilla3 version="3.67.1" platform="windows">
\t<Servers>
\t\t<Server>
\t\t\t<Host>{target}</Host>
\t\t\t<Port>{port}</Port>
\t\t\t<Protocol>0</Protocol>
\t\t\t<Type>0</Type>
\t\t\t<User>{user}</User>
\t\t\t<Pass encoding="base64">{MARKER_B64}</Pass>
\t\t\t<Logontype>1</Logontype>
\t\t\t<PasvMode>MODE_DEFAULT</PasvMode>
\t\t\t<Name>Nightly backups</Name>
\t\t\t<RemoteDir>1 0 7 backups</RemoteDir>
\t\t</Server>
\t</Servers>
</FileZilla3>"""
    if kind == "mysql":
        return (f"# Reporting replica: read-only account for the finance dashboards.\n[client]\nhost={target}\n"
                f"port={port}\nuser={user}\npassword={MARKER}\ndatabase=reporting")
    if kind == "smb":
        return (f"# mount -t cifs //{target}/backups /mnt/backups -o credentials=/root/backup-share.cred,vers=3.0\n"
                f"username={user}\npassword={MARKER}\ndomain=CORP")
    if kind == "git":
        scheme = "https" if port == 443 else "http"
        address = target if port in (80, 443) else f"{target}:{port}"
        return f"{scheme}://{user}:{MARKER}@{address}"
    return (f"APP_ENV=production\nDATABASE_POOL=10\nREDIS_URL=redis://:{MARKER}@{target}:{port}/0\n"
            "SESSION_TTL=3600")


def item(kind, target, port=None, user=None, location="documents"):
    """A new breadcrumb plan item; ValueError for an unknown kind or a target, port or user that is not one."""
    if kind not in KINDS:
        raise ValueError(f"A breadcrumb is one of {', '.join(KINDS)}")
    title, filename, protocol, default_port, default_user = KINDS[kind]
    target = (target or "").strip()
    if not HOST.fullmatch(target):
        raise ValueError("The target is the host name or IPv4 address of the decoy it leads to")
    port = default_port if port is None else port
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("The port is 1 to 65535")
    user = default_user if user is None else user.strip()
    if kind != "redis" and not USER.fullmatch(user):
        raise ValueError("The user name is 1 to 64 letters, digits and . _ @ \\ -")
    if location not in ("documents", "shared"):
        raise ValueError("A breadcrumb goes in documents or shared")
    return {"id": ITEM + secrets.token_hex(6), "title": title, "surface": "endpoint", "filename": filename,
            "location": location, "text": _template(kind, target, port, user), "audience": "restricted",
            "breadcrumb": {"kind": kind, "protocol": protocol, "target": target, "port": port, "user": user}}


def is_breadcrumb(plan_item):
    return isinstance(plan_item, dict) and isinstance(plan_item.get("breadcrumb"), dict)


def password(client_id, item_id, sensor):
    """The breadcrumb's password on `sensor`: 16 characters derived from the manager's secret, the same each time,
    different on every host and for every client and item."""
    digest = hmac.new(settings.SECRET_KEY.encode(), f"breadcrumb|{client_id}|{item_id}|{sensor}".encode(),
                      hashlib.sha256).digest()
    return "".join(_ALPHABET[b % len(_ALPHABET)] for b in digest[:14]) + "!" + str(digest[14] % 10)


def text_for(client_id, plan_item, sensor):
    """The item's text as placed on `sensor`: its own password where the marker is."""
    if not is_breadcrumb(plan_item):
        return plan_item["text"]
    secret = password(client_id, plan_item["id"], sensor)
    return (plan_item["text"].replace(MARKER_B64, base64.b64encode(secret.encode()).decode())
            .replace(MARKER, secret))


def honey(client_id, items, sensors):
    """(password, label) of every breadcrumb of `items` on every one of `sensors`."""
    return [(password(client_id, row["id"], sensor), f"{LABEL}{row['id']}:{sensor}")
            for row in items if is_breadcrumb(row) for sensor in sensors]


def located(label):
    """(item id, sensor) of a breadcrumb match label, or None."""
    if not isinstance(label, str) or not label.startswith(LABEL):
        return None
    item_id, _, sensor = label[len(LABEL):].partition(":")
    return (item_id, sensor) if item_id and sensor else None
