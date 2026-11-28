"""Verify an operator-selected release directory before installation or recovery."""
import argparse
import hashlib
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_release(directory, trusted_key, version):
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(rc[1-9][0-9]*)?(?:\+[a-z0-9.]+)?", version)
    if not match:
        raise ValueError("Invalid release version")
    # Older artifacts can restore the removed report, including a prerelease at the floor.
    base = tuple(int(part) for part in match.groups()[:3])
    if base < (2, 0, 2) or (base == (2, 0, 2) and match[4]):
        raise ValueError("Release is below the minimum permitted version 2.0.2")
    key = load_pem_public_key(trusted_key.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 trust root")
    data = (directory/"SHA256SUMS").read_bytes()
    key.verify((directory/"SHA256SUMS.sig").read_bytes(), data)
    expected = {f"deceptionfield-{version}-py3-none-any.whl", f"deceptionfield-{version}.tar.gz", f"deceptionfield-breadcrumb-{version}.pyz", "sbom.cdx.json"}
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
    print(f"Verified Deceptionfield {args.version} against the selected trust root.")
