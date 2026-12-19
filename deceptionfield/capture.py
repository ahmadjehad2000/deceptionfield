"""What a network decoy keeps of a request or a connection: an observation's `detail` (contracts.Detail).

Used by the sensor when it serves a hit and by the manager when it stores one. No Django here. The Go agent's
agent/internal/listener/capture.go is the same code in Go: the limits, the redaction patterns and the field names
below must stay equal in both.

Everything a client sends is hostile and may be someone's real secret:

- text is reduced to printable ASCII (every other byte becomes `.`), so no control character, NUL or bidirectional
  mark is ever stored, and cut to a fixed length;
- a password is never kept. A sensor sends the user name, the password's length and the first 8 hex digits of its
  SHA-256. Those 32 bits with the length would still let whoever reads them test a guess, so the manager stores
  them under a key of its own (`keyed`): repeats of one guess stay equal, and nothing stored, exported or shown
  can be tested against a word list;
- an excerpt is redacted before it is cut (`redact`): values of password-like fields (in a form, a JSON object
  or a multipart form), `PASS`, `AUTH` and `LOGIN` lines, `Authorization` and `Cookie` headers. When anything was redacted the digest and the hex of the bytes are left
  out, because they would let the secret be guessed back.
"""
import base64
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qsl, unquote_plus

VERSION = 1
# Bytes of events in one request to the manager, well inside the 512 KB it reads (settings.DATA_UPLOAD_MAX_MEMORY_SIZE):
# a hundred events with full details are more than that.
BATCH_BYTES = 256 * 1024
BODY_READ_MAX = 4096  # Bytes of a request body an HTTP decoy reads.
STREAM_READ_MAX = 1024  # Bytes a TCP decoy reads from a client.
STREAM_READ_SECONDS = 3  # How long a TCP decoy waits for them.
EXCERPT_MAX = 256  # Characters of an excerpt.
HEX_BYTES = 64  # First bytes of a TCP payload kept as hex.
TEXT_MAX = 256  # A path or a header value.
QUERY_NAMES, QUERY_NAME_MAX = 16, 64
USERNAME_MAX = 120
VERSION_MAX = 120  # An SSH client's version line.
# Bytes of one detail as JSON. Above what the limits below add up to when every character is one JSON escapes
# (a quote or a backslash, two bytes each): a client must not be able to make its own request unrecordable by
# what it sends.
DETAIL_MAX = 8192
HEADERS = ("user-agent", "referer", "accept-language", "x-forwarded-for", "via", "content-type", "host")
# Methods a decoy refuses with 405 but records; GET and HEAD are answered.
REFUSED_METHODS = ("POST", "PUT", "PATCH", "DELETE")
USER_FIELDS = ("username", "user", "email", "login")
PASSWORD_FIELDS = ("password", "pass", "passwd", "pwd")
REDACTED = b"[redacted]"

# A value: a quoted string (an escaped quote does not end it), one already redacted, a quote that never closes
# (everything after it), or everything up to the next `&` or white space. Too much is redacted before too little.
_VALUE = rb"""("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\[redacted\]|["'][\s\S]*|[^&\s]*)"""
_FIELD = re.compile(
    rb"""(?i)((?:pass(?:word|wd|phrase|code)?|pwd?|pin|secret|token|api[_-]?key|credentials?)["']?\s*[=:]\s*)"""
    + _VALUE)
# A line that hands over a secret: FTP and POP3 `PASS`, SMTP and Redis `AUTH`, IMAP `tag LOGIN user password`.
_LINE = re.compile(rb"(?im)^(\s*(?:\S+\s+)?(?:pass|auth(?:enticate)?|login)\s+)[^\r\n]+")
_HEADER = re.compile(rb"(?im)^(\s*(?:(?:proxy-)?authorization|cookie)\s*:\s*)[^\r\n]+")
# A multipart form's field named like a secret: the first line of its value.
_PART = re.compile(rb"""(?i)(name="[^"\r\n]*(?:pass|pwd|pin|secret|token|key)[^"\r\n]*"[^\r\n]*(?:\r?\n[^\r\n]+)*"""
                   rb"""\r?\n\r?\n)[^\r\n]*""")
# The same three for an excerpt that is already printable text, where a line break has become a dot: the rest of
# the excerpt goes, since nothing says where the line ends.
_FLAT = re.compile(rb"(?i)((?:^|\.)\s*(?:(?:\S+\s+)?(?:pass|auth(?:enticate)?|login)\s+|(?:proxy-)?authorization\s*:\s*"
                   rb"""|cookie\s*:\s*)|name="[^"]*(?:pass|pwd|pin|secret|token|key)[^"]*").+""")


def printable(data, limit):
    """`data` (bytes, or text read as Latin-1) as printable ASCII of at most `limit` characters; every other byte
    is a dot."""
    codes = data[:limit] if isinstance(data, bytes) else map(ord, data[:limit])
    return "".join(chr(code) if 0x20 <= code <= 0x7e else "." for code in codes)


def _raw(value):
    return value if isinstance(value, bytes) else value.encode("utf-8", "replace")


def redact(data):
    """(`data` with secrets replaced by `[redacted]`, whether anything was replaced)."""
    out = data
    for pattern in (_HEADER, _LINE, _PART, _FIELD):
        out = pattern.sub(lambda m: m[1] + REDACTED, out)
    return out, out != data


def password(value):
    """What a sensor sends of a password tried: its length in bytes and 8 hex digits of its SHA-256. The manager
    stores the digest keyed (`keyed`)."""
    raw = _raw(value)
    return {"password_length": min(len(raw), 8192), "password_digest": hashlib.sha256(raw).hexdigest()[:8]}


def keyed(detail, key):
    """A detail (a dict) with its password digest replaced by 8 hex digits of an HMAC under `key` (bytes) of the
    length and the digest a sensor sent: equal for a repeat of the same guess, and useless for testing one without
    the key. A detail without a password is returned as it is."""
    credential = detail.get("credential")
    if isinstance(credential, dict) and credential.get("password_digest"):
        sent = f"{credential.get('password_length')}:{credential['password_digest']}".encode()
        credential["password_digest"] = hmac.new(key, sent, hashlib.sha256).hexdigest()[:8]
    return detail


def _first(pairs, names):
    for name in names:
        for key, value in pairs:
            if key == name and isinstance(value, str):
                return value
    return None


def _credential(method, user, secret):
    if user is None and secret is None:
        return None
    out = {"method": method, "username": printable(_raw(user or ""), USERNAME_MAX)}
    if secret is not None:
        out.update(password(secret))
    return out


def basic(value):
    """The credential of an `Authorization: Basic` value, or None when it is not one."""
    scheme, _, rest = value.strip().partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        user, sep, secret = base64.b64decode(rest.strip(), validate=True).partition(b":")
    except ValueError:
        return None
    return _credential("basic", user, secret if sep else None)


def posted(content_type, body):
    """The credential of a posted sign-in form or JSON object, by its field names; None when it carries none.
    A body that starts with `{` is read as JSON whatever its content type says."""
    kind = content_type.split(";")[0].strip().lower()
    if kind == "application/json" or body.lstrip()[:1] == b"{":
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return None
        if not isinstance(data, dict):
            return None
        pairs, method = [(str(key).lower(), value) for key, value in data.items()], "json"
    elif kind in ("application/x-www-form-urlencoded", ""):
        try:
            pairs = [(key.lower(), value) for key, value in parse_qsl(body.decode("latin-1"), keep_blank_values=True)]
        except ValueError:
            return None
        method = "form"
    else:
        return None
    return _credential(method, _first(pairs, USER_FIELDS), _first(pairs, PASSWORD_FIELDS))


def referer(value):
    """Scheme, host and path only: a query, a fragment and any user:password are dropped."""
    for mark in ("?", "#"):
        value = value.split(mark)[0]
    scheme, sep, rest = value.partition("://")
    if not sep:
        return value
    authority, slash, path = rest.partition("/")
    return scheme + sep + authority.rpartition("@")[2] + slash + path


def http(head, body, matched):
    """The detail of one HTTP request: `head` is the request head as read (bytes), `body` what was read of the body
    (at most BODY_READ_MAX bytes), `matched` whether the path is a placement's. A placement's path is not kept:
    the placement names it, and a tokenised one ends in the bait token, which the manager holds only a digest of."""
    lines = head.split(b"\r\n")
    target = lines[0].split()[1].decode("latin-1") if len(lines[0].split()) > 1 else ""
    path, _, query = target.partition("?")
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            headers.setdefault(name.strip().lower().decode("latin-1"), value.strip().decode("latin-1"))
    out = {}
    if not matched:
        out["path"] = printable(path, TEXT_MAX)
    names = []
    for part in query.split("&"):
        name = printable(_raw(unquote_plus(part.partition("=")[0])), QUERY_NAME_MAX)
        if name and name not in names:
            names.append(name)
    if names:
        out["query_names"] = names[:QUERY_NAMES]
    kept = {name: printable(referer(headers[name]) if name == "referer" else headers[name], TEXT_MAX)
            for name in HEADERS if headers.get(name)}
    if kept:
        out["headers"] = kept
    credential = None
    authorization = headers.get("authorization", "")
    if authorization:
        scheme = authorization.split(" ")[0].lower()
        out["auth"] = scheme if scheme in ("basic", "bearer") else "other"
        credential = basic(authorization)
    declared = headers.get("content-length", "")
    if declared.isascii() and declared.isdigit() and len(declared) <= 15:
        out["body_declared"] = int(declared)
    if body:
        credential = credential or posted(headers.get("content-type", ""), body)
        clean, changed = redact(body)
        out.update(body_bytes=len(body), body_excerpt=printable(clean, EXCERPT_MAX))
        if changed:
            out["redacted"] = True
        else:
            out["body_sha256"] = hashlib.sha256(body).hexdigest()
    detail = {"v": VERSION, "http": out}
    if credential:
        detail["credential"] = credential
    return detail


def stream(data, sent, seconds, truncated=False, client_version=None, received=None):
    """The detail of one TCP connection: `data` is what the client sent first (at most STREAM_READ_MAX bytes),
    `sent` the bytes written to it. A proxied SSH connection keeps no bytes: only how many passed (`received`)
    and the client's version line, which SSH sends in clear."""
    count = len(data) if received is None else received
    out = {"bytes_in": min(count, 2**53), "bytes_out": min(sent, 2**53), "duration_ms": max(0, min(int(seconds * 1000), 3600000))}
    if truncated:
        out["truncated"] = True
    if data:
        clean, changed = redact(data)
        out["excerpt"] = printable(clean, EXCERPT_MAX)
        if changed:
            out["redacted"] = True
        else:
            out.update(hex=data[:HEX_BYTES].hex(), sha256=hashlib.sha256(data).hexdigest())
    if client_version:
        out["client_version"] = printable(client_version, VERSION_MAX)
    return {"v": VERSION, "stream": out}


def scrub(detail):
    """A validated detail (a dict) as the manager stores it: the excerpts redacted once more, so that an agent
    that did not redact still leaves no secret, and what could give one back removed with them."""
    for block, excerpt, digests in (("http", "body_excerpt", ("body_sha256",)), ("stream", "excerpt", ("sha256", "hex"))):
        part = detail.get(block)
        if not part or not part.get(excerpt):
            continue
        clean, changed = redact(_FLAT.sub(lambda m: m[1] + REDACTED, part[excerpt].encode()))
        changed = changed or clean != part[excerpt].encode()
        if changed:
            part[excerpt] = printable(clean, EXCERPT_MAX)
            part["redacted"] = True
            for name in digests:
                part.pop(name, None)
    return detail
