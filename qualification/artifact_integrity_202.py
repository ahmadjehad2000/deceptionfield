"""Verify package membership and both signature and content tamper rejection, on copies."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import zipfile

from cryptography.exceptions import InvalidSignature
from deceptionfield.updates import verify_release


def changed(path):
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)


def check_members(names):
    forbidden = []
    for name in names:
        path = PurePosixPath(name)
        parts = path.parts
        if (path.is_absolute() or ".." in parts or ".local" in parts or "__pycache__" in parts
                or path.suffix.lower() in {".key", ".pass", ".dpapi", ".pyc"}
                or name.endswith(("/deceptionfield/shift.py", "/templates/shift.html"))
                or name == "deceptionfield/shift.py"):
            forbidden.append(name)
    if forbidden:
        raise ValueError(f"Forbidden archive members: {forbidden}")
    return len(names)


def verify(bundle, trust):
    version = "2.0.2"
    manifest_digest = hashlib.sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest()
    verify_release(bundle, trust, version, manifest_sha256=manifest_digest)
    other_digest = f"{int(manifest_digest, 16) ^ 1:064x}"
    try:
        verify_release(bundle, trust, version, manifest_sha256=other_digest)
    except ValueError as exc:
        if "approved release digest" not in str(exc):
            raise
    else:
        raise AssertionError("A different signed build was accepted under the approved digest")
    wheel = next(bundle.glob("*.whl"))
    source = next(bundle.glob("*.tar.gz"))
    with zipfile.ZipFile(wheel) as archive:
        wheel_count = check_members(archive.namelist())
        required_runtime = {"deceptionfield/microsoft.py", "deceptionfield/microsoft_events.py",
                            "deceptionfield/microsoft_models.py", "deceptionfield/microsoft_api.py",
                            "deceptionfield/templates/microsoft_sources.html",
                            "deceptionfield/migrations/0031_microsoft_placements.py",
                            "deceptionfield/migrations/0032_fleet_minute_index.py",
                            "deceptionfield/migrations/0033_retentionreceipt.py"}
        missing = required_runtime.difference(archive.namelist())
        if missing:
            raise ValueError(f"Missing wheel members: {sorted(missing)}")
    with tarfile.open(source) as archive:
        members = archive.getnames()
        source_count = check_members(members)
        for required in (*sorted(required_runtime), "deployment/microsoft/sandbox.py",
                         "deployment/integrations/microsoft/microsoft_rules.xml",
                         "deployment/integrations/microsoft/ms-blob-read.json", "docs/MICROSOFT.md",
                         "qualification/real_webhook_202.py", "docs/START_HERE.md", "docs/wiki/Home.md",
                         "LICENSE", "NOTICE", "Dockerfile"):
            if f"deceptionfield-{version}/{required}" not in members:
                raise ValueError(f"Missing source member: {required}")
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "bundle"
        shutil.copytree(bundle, copy)
        sig = copy / "SHA256SUMS.sig"
        changed(sig)
        try:
            verify_release(copy, trust, version)
        except InvalidSignature:
            pass
        else:
            raise AssertionError("Changed signature was accepted")
        shutil.copyfile(bundle / sig.name, sig)
        changed(copy / wheel.name)
        try:
            verify_release(copy, trust, version)
        except ValueError as exc:
            if "Digest mismatch" not in str(exc):
                raise
        else:
            raise AssertionError("Changed wheel was accepted")
    try:
        verify_release(bundle, trust, "2.0.1rc1")
    except ValueError as exc:
        if "minimum" not in str(exc):
            raise
    else:
        raise AssertionError("Downgrade below the withdrawal floor was accepted")
    return dict(version=version, wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),
                source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                wheel_members=wheel_count, source_members=source_count, forbidden_members=[],
                valid_signature_accepted=True, modified_signature_rejected=True,
                modified_wheel_rejected=True, downgrade_rejected=True,
                manifest_sha256=manifest_digest, other_build_pin_rejected=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--trusted-key", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.bundle, args.trusted_key), indent=2))
