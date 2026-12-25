"""What the manager keeps of a sign-in tried on a decoy (contracts.Credential), before it stores the detail.

A credential is hostile input and may be someone's real secret, so each part is kept in the one form that is
useful and safe:

- the password's digest is stored under the manager's key (capture.keyed): a fingerprint that stays equal for a
  repeat of one password, across clients, and that cannot be tested against a word list without the key;
- its shape (length, classes, mask) and whether it is a common password or one of the client's own honey or
  breadcrumb passwords are kept beside it;
- its cleartext, which a research sensor sends for a protocol that carries it in clear, is encrypted with a key
  derived from the manager's secret (never in the database), and dropped after its retention (`purge`);
- a challenge-response (NTLM, MySQL, VNC) is tested at once against the honey and breadcrumb passwords the
  manager knows, then dropped: only a keyed fingerprint of the response is stored, without the challenge, so
  nothing stored can be cracked, even with the key.

No Django models here: callers pass the key, the capture level and the passwords to test against.
"""
import base64
import hashlib
import hmac
import json
import struct
from functools import cache, lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from . import capture

DATA = Path(__file__).parent / "data"
RESEARCH, STANDARD = capture.CAPTURE_LEVELS[1], capture.CAPTURE_LEVELS[0]


def fernet(secret):
    """The cipher a cleartext password is stored under, from the manager's secret (`secret`, text)."""
    key = hashlib.sha256(b"deceptionfield.capture:" + secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def keyed_fp(key, value):
    """16 hex digits of an HMAC under `key` (bytes) of `value` (bytes or text)."""
    raw = value if isinstance(value, bytes) else value.encode()
    return hmac.new(key, raw, hashlib.sha256).hexdigest()[:16]


@cache
def common():
    """(length, sha-256 prefix) of every common password: what a standard sensor sends of one."""
    out = set()
    for line in (DATA / "common_passwords.txt").read_text(encoding="utf-8").splitlines():
        if line:
            raw = line.encode()
            out.add((len(raw), hashlib.sha256(raw).hexdigest()[:8]))
    return frozenset(out)


@cache
def tools():
    """Known client fingerprints (capture.fingerprint) and the tool each names."""
    path = DATA / "client_fingerprints.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


# --- Challenge-responses -------------------------------------------------------------------------------------


def _md4(data):
    """MD4 (RFC 1320), which NTLM's NT hash is made of; OpenSSL 3 no longer offers it."""
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rotl(v, s): return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    message = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for offset in range(0, len(message), 64):
        x = struct.unpack("<16I", message[offset:offset + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in range(16):
            k, s = i, (3, 7, 11, 19)[i % 4]
            a = rotl((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        for i in range(16):
            k, s = (i % 4) * 4 + i // 4, (3, 5, 9, 13)[i % 4]
            a = rotl((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        for i in range(16):
            k, s = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[i], (3, 9, 11, 15)[i % 4]
            a = rotl((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


@lru_cache(maxsize=20_000)  # The slow half of comparing a proof; the planted passwords are compared again and again.
def nt_hash(password):
    return _md4(password.encode("utf-16-le"))


def _des(key7, block):
    """DES of one 8-byte block under a 7-byte key (as NTLMv1 spreads its hash), through TripleDES with three
    equal keys, which is single DES."""
    bits = int.from_bytes(key7, "big")
    key = bytes((((bits >> (49 - 7 * i)) & 0x7F) << 1) for i in range(8))
    encryptor = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _des8(key8, block):
    encryptor = Cipher(TripleDES(key8 * 3), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def ntlmv1_response(password, challenge):
    key = nt_hash(password) + b"\x00" * 5
    return b"".join(_des(key[i:i + 7], challenge) for i in (0, 7, 14))


def ntlmv2_proof(password, user, domain, challenge, blob):
    v2 = hmac.new(nt_hash(password), (user.upper() + domain).encode("utf-16-le"), hashlib.md5).digest()
    return hmac.new(v2, challenge + blob, hashlib.md5).digest()


def mysql_native(password, nonce):
    stage1 = hashlib.sha1(password.encode()).digest()
    mix = hashlib.sha1(nonce + hashlib.sha1(stage1).digest()).digest()
    return bytes(a ^ b for a, b in zip(stage1, mix))


def mysql_sha2(password, nonce):
    stage1 = hashlib.sha256(password.encode()).digest()
    mix = hashlib.sha256(hashlib.sha256(stage1).digest() + nonce).digest()
    return bytes(a ^ b for a, b in zip(stage1, mix))


def vnc_response(password, challenge):
    # VNC uses the password's first 8 bytes, each with its bits reversed, as a DES key.
    key = bytes(int(f"{byte:08b}"[::-1], 2) for byte in password.encode("latin-1", "replace")[:8].ljust(8, b"\x00"))
    return _des8(key, challenge[:8]) + _des8(key, challenge[8:16])


def answers(scheme, password, challenge, response, user="", domain=""):
    """Whether `response` is what `password` answers to `challenge` with in `scheme`."""
    try:
        if scheme == "ntlmv2":
            return len(response) > 16 and hmac.compare_digest(
                ntlmv2_proof(password, user, domain, challenge, response[16:]), response[:16])
        if scheme == "ntlmv1":
            return hmac.compare_digest(ntlmv1_response(password, challenge), response[:24])
        if scheme == "mysql-native":
            return hmac.compare_digest(mysql_native(password, challenge), response)
        if scheme == "mysql-sha2":
            return hmac.compare_digest(mysql_sha2(password, challenge), response)
        if scheme == "vnc":
            return len(challenge) == 16 and hmac.compare_digest(vnc_response(password, challenge), response)
    except (ValueError, UnicodeError):
        return False
    return False


# --- What is stored -------------------------------------------------------------------------------------------


def _matches(credential, honey):
    """The label of the honey or breadcrumb password `credential` used, or None. `honey` is a list of
    (password, label). Tested on the cleartext when there is one, else on the challenge-response, else on the
    length and digest a standard sensor sends."""
    cleartext = credential.get("password")
    challenge = credential.get("challenge")
    for secret, label in honey:
        if cleartext is not None:
            if hmac.compare_digest(capture.printable(secret.encode(), capture.PASSWORD_KEPT_MAX), cleartext):
                return label
        elif challenge:
            if answers(challenge["scheme"], secret, bytes.fromhex(challenge["challenge"]),
                       bytes.fromhex(challenge["response"]), credential.get("username", ""),
                       credential.get("domain", "")):
                return label
        elif credential.get("password_digest"):
            sent = capture.password(secret)
            if (sent["password_length"], sent["password_digest"]) == (credential.get("password_length"),
                                                                    credential["password_digest"]):
                return label
    return None


def store(detail, key, cipher, level, honey=()):
    """`detail` (a stored dict, contracts.Detail.stored) as the observation keeps it, changed in place and
    returned. `key` keys the fingerprints (services.digest_key), `cipher` encrypts a cleartext (`fernet`),
    `level` is the sensor's capture level: a standard sensor's cleartext and session are dropped whatever it
    sent. `honey` is (password, label) of the passwords a match is looked for in."""
    if level != RESEARCH:
        detail.pop("session", None)
    credential = detail.get("credential")
    if not isinstance(credential, dict):
        return capture.keyed(detail, key)
    sent = (credential.get("password_length"), credential.get("password_digest"))
    if credential.get("password_digest") and sent in common():
        credential["common"] = True
    label = _matches(credential, honey)
    if label:
        credential["match"] = label
    challenge = credential.pop("challenge", None)
    if challenge:
        credential["response_fp"] = keyed_fp(key, bytes.fromhex(challenge["response"]))
        credential["scheme"] = challenge["scheme"]
    cleartext = credential.pop("password", None)
    if cleartext is not None and level == RESEARCH and credential.get("method") in capture.CLEARTEXT_METHODS:
        credential["secret_enc"] = cipher.encrypt(cleartext.encode()).decode()
    return capture.keyed(detail, key)


def reveal(credential, cipher):
    """The cleartext of a stored credential's encrypted password, or None when there is none (standard capture,
    a challenge-response, or one past its retention) or it cannot be read with this key."""
    token = credential.get("secret_enc") if isinstance(credential, dict) else None
    if not token:
        return None
    try:
        return cipher.decrypt(token.encode()).decode()
    except InvalidToken:
        return None


def tool(detail):
    """The tool a detail's client fingerprint names, or None."""
    fp = (detail.get("stream") or {}).get("tool_fp")
    return tools().get(fp) if fp else None
