"""Verify an operator-selected release directory before installation or recovery."""
import argparse
import hashlib
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


VERSION = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:(?:a|b|rc)[0-9]+)?(?:\+[a-z0-9.]+)?")


def verify_release(directory, trusted_key, version):
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("Invalid release version")
    key = load_pem_public_key(trusted_key.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 trust root")
    data = (directory/"SHA256SUMS").read_bytes()
    key.verify((directory/"SHA256SUMS.sig").read_bytes(), data)
    # Releases below 2.0.0 keep the 1.x file names so a 1.x recovery still verifies.
    prefix = "rusefield" if tuple(int(part) for part in match.group(1, 2, 3)) < (2, 0, 0) else "deceptionfield"
    expected = {f"{prefix}-{version}-py3-none-any.whl", f"{prefix}-{version}.tar.gz", "sbom.cdx.json"}
    for row in data.decode("ascii").splitlines():
        checksum, name = row.split("  ", 1)
        if name not in expected:
            raise ValueError("Unexpected or repeated release member")
        with (directory/name).open("rb") as stream:
            if hashlib.file_digest(stream,"sha256").hexdigest() != checksum:
                raise ValueError(f"Digest mismatch for {name}")
        expected.remove(name)
    if expected:
        raise ValueError("Incomplete release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("--trusted-key",type=Path,required=True)
    parser.add_argument("--version",required=True)
    args = parser.parse_args()
    try:
        verify_release(args.directory,args.trusted_key,args.version)
    except (OSError, ValueError, InvalidSignature) as exc:
        parser.exit(1, f"Release verification failed ({type(exc).__name__}).\n")
    print(f"Verified deceptionfield {args.version} against the selected trust root.")
