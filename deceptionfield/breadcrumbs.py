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
import json
import random
import re
import secrets

from django.conf import settings

MARKER = "@@BREADCRUMB_PASSWORD@@"
MARKER_B64 = "@@BREADCRUMB_PASSWORD_B64@@"
MARKER_WINSCP = "@@BREADCRUMB_PASSWORD_WINSCP@@"  # The password as WinSCP keeps it (winscp_password).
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
    "rdp": ("Remote desktop connection", "jump-host.rdp", "rdp", 3389, "svc-jump"),
    # Edits in each user's profile (location `profile`, an agent that says profile-edit): the crumbs package of
    # the agent records what it adds and takes exactly that out again.
    "ssh-config": ("SSH client host entry", "ssh-config", "ssh", 22, "deploy"),
    "history": ("Shell history lines", "history", "ssh", 22, "deploy"),
    "putty": ("PuTTY saved session", "putty-session", "ssh", 22, "deploy"),
    "winscp": ("WinSCP saved session", "winscp-session", "ssh", 22, "deploy"),
}
EDITS = ("ssh-config", "history", "putty", "winscp")
# What a history breadcrumb's lines sign in to, with its usual port and account.
VIA = {"ssh": (22, "deploy"), "mysql": (3306, "app_reporting"), "smb": (445, "svc-backup"), "ftp": (21, "svc-ftp-backup"),
       "redis": (6379, "")}


def _alias(target):
    """A short host alias for a saved session or SSH host entry: the first label of a name, or the last octet."""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", target):
        return f"build-{target.rsplit('.', 1)[1]}"
    return target.split(".")[0][:40]


def _history(via, target, port, user):
    """{unix, powershell}: command lines someone typed that sign in to the decoy with the password."""
    if via == "ssh":
        unix = [f"ssh -p {port} {user}@{target}" if port != 22 else f"ssh {user}@{target}",
                f"sshpass -p '{MARKER}' ssh {'-p %d ' % port if port != 22 else ''}{user}@{target} 'df -h /srv/backups'"]
        ps = [f"plink.exe -ssh -P {port} -l {user} -pw {MARKER} {target} \"df -h /srv/backups\""]
    elif via == "mysql":
        unix = [f"mysql -h {target} -P {port} -u {user} -p'{MARKER}' reporting"]
        ps = [f"mysql.exe -h {target} -P {port} -u {user} -p{MARKER} reporting"]
    elif via == "smb":
        unix = [f"smbclient //{target}/backups -U '{user}%{MARKER}' -c ls"]
        ps = [f"net use \\\\{target}\\backups /user:CORP\\{user} {MARKER}"]
    elif via == "ftp":
        unix = [f"curl -u '{user}:{MARKER}' ftp://{target}:{port}/backups/"]  # gitleaks:allow (a template)
        ps = [f"curl.exe -u {user}:{MARKER} ftp://{target}:{port}/backups/"]
    else:
        unix = [f"redis-cli -h {target} -p {port} -a '{MARKER}' info keyspace"]
        ps = [f"redis-cli.exe -h {target} -p {port} -a {MARKER} info keyspace"]
    return {"unix": unix, "powershell": ps}


def _session(kind, target, port, user):
    if kind == "putty":
        return {"root": "Software\\SimonTatham\\PuTTY\\Sessions", "name": _alias(target), "values": [
            {"name": "HostName", "string": target}, {"name": "PortNumber", "dword": port},
            {"name": "UserName", "string": user}, {"name": "Protocol", "string": "ssh"}]}
    return {"root": "Software\\Martin Prikryl\\WinSCP 2\\Sessions", "name": _alias(target), "values": [
        {"name": "HostName", "string": target}, {"name": "PortNumber", "dword": port},
        {"name": "UserName", "string": user}, {"name": "Password", "string": MARKER_WINSCP},
        {"name": "FSProtocol", "dword": 2}]}


# WinSCP's stored-password scheme (not encryption: a fixed, published obfuscation that credential tools reverse,
# which is the point of the lure). The key is the user name followed by the host name.
_WINSCP_MAGIC, _WINSCP_FLAG, _WINSCP_MAXLEN = 0xA3, 0xFF, 50


def _winscp_char(value):
    value = (~value ^ _WINSCP_MAGIC) & 0xFF
    return "0123456789ABCDEF"[value >> 4] + "0123456789ABCDEF"[value & 0x0F]


def winscp_password(host, user, password, seed: bytes = b""):
    """`password` as WinSCP stores it for `user` on `host`; the padding is drawn from `seed`, so the same inputs
    give the same text."""
    rng = random.Random(seed or secrets.token_bytes(16))
    clear = (user + host + password).encode("latin-1")
    shift = rng.randrange(_WINSCP_MAXLEN - len(clear)) if len(clear) < _WINSCP_MAXLEN else 0
    out = [_winscp_char(_WINSCP_FLAG), _winscp_char(0), _winscp_char(len(clear)), _winscp_char(shift)]
    out += [_winscp_char(rng.randrange(256)) for _ in range(shift)]
    out += [_winscp_char(byte) for byte in clear]
    while len("".join(out)) < _WINSCP_MAXLEN * 2:
        out.append(_winscp_char(rng.randrange(256)))
    return "".join(out)


def winscp_reveal(host, user, text):
    """The password in a WinSCP-stored `text`, as credential tools read it (for tests and for evidence)."""
    pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
    values = [(~(int(pair, 16) ^ _WINSCP_MAGIC)) & 0xFF for pair in pairs]
    flag, rest = values[0], values[1:]
    if flag == _WINSCP_FLAG:
        rest = rest[1:]
        length, rest = rest[0], rest[1:]
    else:
        length = flag
    shift, rest = rest[0], rest[1:]
    clear = bytes(rest[shift:shift + length]).decode("latin-1")
    key = user + host
    return clear[len(key):] if flag == _WINSCP_FLAG and clear.startswith(key) else clear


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
    if kind == "rdp":
        address = target if port == 3389 else f"{target}:{port}"
        return "\r\n".join(["screen mode id:i:2", "use multimon:i:0", "desktopwidth:i:1920", "desktopheight:i:1080",
                            "session bpp:i:32", f"full address:s:{address}", "prompt for credentials:i:0",
                            "authentication level:i:2", "negotiate security layer:i:1", f"username:s:CORP\\{user}",
                            ""])
    if kind == "ssh-config":
        lines = [f"Host {_alias(target)}", f"    HostName {target}"] + ([f"    Port {port}"] if port != 22 else []) \
            + [f"    User {user}", "    ServerAliveInterval 60"]
        return json.dumps({"block": "\n".join(lines) + "\n"})
    if kind in ("putty", "winscp"):
        return json.dumps(_session(kind, target, port, user))
    return (f"APP_ENV=production\nDATABASE_POOL=10\nREDIS_URL=redis://:{MARKER}@{target}:{port}/0\n"
            "SESSION_TTL=3600")


def item(kind, target, port=None, user=None, location="documents", via=None):
    """A new breadcrumb plan item; ValueError for an unknown kind or a target, port or user that is not one. A
    history breadcrumb signs in over `via` (ssh, mysql, smb, ftp or redis; ssh by default)."""
    if kind not in KINDS:
        raise ValueError(f"A breadcrumb is one of {', '.join(KINDS)}")
    title, filename, protocol, default_port, default_user = KINDS[kind]
    if kind == "history":
        via = via or "ssh"
        if via not in VIA:
            raise ValueError(f"History lines sign in over one of {', '.join(VIA)}")
        protocol, (default_port, default_user) = via, VIA[via]
    elif via is not None:
        raise ValueError("Only history lines choose what they sign in over")
    target = (target or "").strip()
    if not HOST.fullmatch(target):
        raise ValueError("The target is the host name or IPv4 address of the decoy it leads to")
    port = default_port if port is None else port
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("The port is 1 to 65535")
    user = default_user if user is None else user.strip()
    if protocol != "redis" and not USER.fullmatch(user):
        raise ValueError("The user name is 1 to 64 letters, digits and . _ @ \\ -")
    if kind in EDITS:
        location = "profile"  # In each user's profile, whatever was asked.
    elif location not in ("documents", "shared"):
        raise ValueError("A breadcrumb goes in documents or shared")
    ident = ITEM + secrets.token_hex(6)
    text = json.dumps(_history(protocol, target, port, user)) if kind == "history" else \
        _template(kind, target, port, user)
    return {"id": ident, "title": title, "surface": "endpoint",
            "filename": f"{filename}-{ident[len(ITEM):]}" if kind in EDITS else filename,
            "location": location, "text": text, "audience": "restricted",
            **({"edit": kind} if kind in EDITS else {}),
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
    text = plan_item["text"]
    if MARKER_WINSCP in text:
        crumb = plan_item["breadcrumb"]
        seed = hmac.new(settings.SECRET_KEY.encode(), f"winscp|{client_id}|{plan_item['id']}|{sensor}".encode(),
                        hashlib.sha256).digest()
        text = text.replace(MARKER_WINSCP, winscp_password(crumb["target"], crumb["user"], secret, seed))
    return text.replace(MARKER_B64, base64.b64encode(secret.encode()).decode()).replace(MARKER, secret)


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
