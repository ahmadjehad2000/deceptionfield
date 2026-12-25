"""The certificate backups are encrypted to (docs/backups.md). Only its public half is ever here."""
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def read(text: str):
    """The certificate in `text`; ValueError says what is wrong with it."""
    if "PRIVATE KEY" in text:
        raise ValueError("That is the private key: keep it off this host. Paste the certificate")
    try:
        found = x509.load_pem_x509_certificates(text.encode())
        key = found[0].public_key()
    except ValueError:
        raise ValueError("That is not a certificate in PEM form") from None
    if len(found) != 1:
        raise ValueError("Paste one certificate")
    if not (isinstance(key, rsa.RSAPublicKey) and key.key_size >= 3072 or isinstance(key, ec.EllipticCurvePublicKey)):
        raise ValueError("Use an RSA key of at least 3072 bits, or an elliptic curve key")
    return found[0]


def fingerprint(text: str) -> str:
    """The certificate's SHA-256, as `openssl x509 -fingerprint -sha256` prints it."""
    raw = read(text).fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(raw[i:i + 2] for i in range(0, len(raw), 2))
