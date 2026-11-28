"""Build versioned release artifacts and verify their Ed25519 manifest locally."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

from build_breadcrumb import build as build_breadcrumb

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def windows_key(path):
    """Keep the local signing seed protected by current-user Windows DPAPI."""
    import base64

    # Only anonymous pipes carry the seed across the PowerShell boundary.
    # DPAPI consumes and returns bytes in the current account's security context.
    def transform(operation, data):
        command = (
            "Add-Type -AssemblyName System.Security; "
            "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd()); "
            f"$r=[Security.Cryptography.ProtectedData]::{operation}($b,$null,'CurrentUser'); "
            "[Console]::Write([Convert]::ToBase64String($r))"
        )
        encoded = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                 input=base64.b64encode(data), stdout=subprocess.PIPE, check=True).stdout
        return base64.b64decode(encoded, validate=True)

    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        encrypted = transform("Protect", Ed25519PrivateKey.generate().private_bytes_raw())
        with path.open("xb") as handle:
            handle.write(encrypted)
    return Ed25519PrivateKey.from_private_bytes(transform("Unprotect", path.read_bytes()))


def main():
    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    parser = argparse.ArgumentParser(description=__doc__)
    keys = parser.add_mutually_exclusive_group(required=True)
    keys.add_argument("--private-key", type=Path)
    keys.add_argument("--windows-protected-key", type=Path)
    parser.add_argument("--public-key", type=Path, help="Existing trusted PEM for the supplied private key")
    parser.add_argument("--out-dir", type=Path, default=root / "dist" / version)
    args = parser.parse_args()
    output = args.out_dir.resolve()
    if output.exists():
        parser.error("Release directory already exists; choose a fresh directory")
    if args.private_key and not args.public_key:
        parser.error("--private-key requires --public-key")
    key = (serialization.load_pem_private_key(args.private_key.read_bytes(), password=None)
           if args.private_key else windows_key(args.windows_protected_key))
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("Expected an Ed25519 key")
    public_key = key.public_key()
    if args.public_key:
        expected = serialization.load_pem_public_key(args.public_key.read_bytes())
        if expected.public_bytes_raw() != public_key.public_bytes_raw():
            parser.error("Public key does not match the signing identity")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir()
        subprocess.run(["uv", "build", "--wheel", "--sdist", "--out-dir", stage], cwd=root, check=True)
        subprocess.run(["uv", "export", "--locked", "--format", "cyclonedx1.5", "--no-dev",
                        "--output-file", stage / "sbom.cdx.json", "--quiet"], cwd=root, check=True)
        # uv adds a fresh UUID and wall-clock timestamp on each export. These
        # optional CycloneDX fields describe the invocation, not the inventory.
        sbom = stage / "sbom.cdx.json"
        inventory = json.loads(sbom.read_bytes())
        inventory.pop("serialNumber", None)
        inventory["metadata"].pop("timestamp", None)
        sbom.write_bytes((json.dumps(inventory, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        (stage / ".gitignore").unlink(missing_ok=True)  # uv's local build directory marker
        endpoint = f"deceptionfield-breadcrumb-{version}.pyz"
        build_breadcrumb(root / "deceptionfield/breadcrumb.py", stage / endpoint)
        names = [endpoint, f"deceptionfield-{version}-py3-none-any.whl", f"deceptionfield-{version}.tar.gz", "sbom.cdx.json"]
        sums = "".join(f"{hashlib.sha256((stage / name).read_bytes()).hexdigest()}  {name}\n" for name in names)
        manifest = sums.encode("ascii")
        signature = key.sign(manifest)
        public_key.verify(signature, manifest)
        (stage / "SHA256SUMS").write_bytes(manifest)
        (stage / "SHA256SUMS.sig").write_bytes(signature)
        (stage / "release.pub").write_bytes(public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        os.rename(stage, output)
    print(sums, end="")
    print("Ed25519 public-key fingerprint (SHA-256 of raw public key):", hashlib.sha256(public_key.public_bytes_raw()).hexdigest())


if __name__ == "__main__":
    main()
