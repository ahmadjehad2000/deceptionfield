#!/usr/bin/env python3
"""Sign a release directory and map git tags to package versions.

Subcommands:
  sign DIR --key-file PEM [--version V] [--public-key-out PATH]
  pep440 TAG            print the PEP 440 version for a git tag (v0.3.0-rc.1 -> 0.3.0rc1)
  is-prerelease TAG     exit 0 if the tag is a pre-release, 1 otherwise
  public-key KEY_FILE --out PATH
                        write the PEM public key derived from an Ed25519 private key
  check-versions IMAGE_TAG [--root DIR]
                        exit 1 and list mismatches unless install.sh and deploy/ default to IMAGE_TAG
"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

TAG = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)(?:-(alpha|beta|rc)\.([0-9]+)|-(hotfix|hf)(?:\.([2-9]|[1-9][0-9]+))?)?")
SUFFIX = {"alpha": "a", "beta": "b", "rc": "rc"}


def spelling(base: str) -> str:
    """The word for a release after the release `base`: `hotfix` for 0.2.5, `hf` from 0.2.6 on."""
    return "hotfix" if tuple(int(n) for n in base.split(".")) < (0, 2, 6) else "hf"


def agent_version(image_tag: str) -> str:
    """The version the agents of a release carry: `hotfix` where the release says `hf`. An agent takes only a version it
    can read as a later one, and those installed since 0.2.5-hotfix know no `hf`."""
    return image_tag.replace("-hf", "-hotfix")


def pep440_from_tag(tag: str) -> str:
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError(f"Unsupported release tag: {tag!r}")
    base, kind, number, hotfix, again = match.groups()
    if hotfix:  # A release after the release: 0.2.6-hf is 0.2.6.post1, 0.2.6-hf.2 is 0.2.6.post2.
        if hotfix != spelling(base):
            raise ValueError(f"Unsupported release tag: {tag!r} (a hotfix of {base} is -{spelling(base)})")
        return f"{base}.post{again or 1}"
    return base if kind is None else f"{base}{SUFFIX[kind]}{number}"


PEP440 = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)(?:(a|b|rc)([0-9]+)|\.post([1-9][0-9]*))?")
KIND = {value: key for key, value in SUFFIX.items()}


def tag_from_pep440(version: str) -> str:
    """Inverse of pep440_from_tag: 0.3.0rc1 -> v0.3.0-rc.1."""
    match = PEP440.fullmatch(version)
    if not match:
        raise ValueError(f"Unsupported package version: {version!r}")
    base, kind, number, post = match.groups()
    if post:
        return f"v{base}-{spelling(base)}" + ("" if post == "1" else f".{post}")
    return f"v{base}" if kind is None else f"v{base}-{KIND[kind]}.{number}"


def check_versions(repo_root: Path, image_tag: str) -> list[str]:
    """Return one message per place whose default DF_VERSION is not image_tag (empty list = consistent)."""
    root = Path(repo_root)
    checks = [
        ("install.sh", re.compile(r"^DF_VERSION=\$\{DF_VERSION:-([^}]+)\}", re.M)),
        ("deploy/compose.yaml", re.compile(r"\$\{DF_VERSION:-([^}]+)\}")),
        ("deploy/.env.example", re.compile(r"^DF_VERSION=(.+)$", re.M)),
    ]
    problems = []
    for name, pattern in checks:
        try:
            text = (root / name).read_text("utf-8")
        except OSError as exc:
            problems.append(f"{name}: cannot read ({exc.__class__.__name__})")
            continue
        found = pattern.findall(text)
        if not found:
            problems.append(f"{name}: no DF_VERSION default found")
        problems += [f"{name}: DF_VERSION default is {v.strip()!r}, expected {image_tag!r}" for v in found if v.strip() != image_tag]
    return problems


def is_prerelease(tag: str) -> bool:
    pep440_from_tag(tag)
    return "-" in tag and "-hotfix" not in tag and "-hf" not in tag


def _load_key(private_pem: bytes) -> Ed25519PrivateKey:
    key = load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def public_pem(private_pem: bytes) -> bytes:
    return _load_key(private_pem).public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def sign(directory: Path, private_pem: bytes, version: str | None = None) -> None:
    """Write SHA256SUMS (two-space format, sorted) and SHA256SUMS.sig for the release members.

    Members are the wheel, sdist and SBOM; with version=None they are discovered by name pattern.
    """
    directory = Path(directory)
    key = _load_key(private_pem)
    if version is None:
        names = sorted(p.name for p in directory.iterdir() if re.fullmatch(r"deceptionfield-.+(-py3-none-any\.whl|\.tar\.gz)", p.name))
        names.append("sbom.cdx.json")
    else:
        names = [f"deceptionfield-{version}-py3-none-any.whl", f"deceptionfield-{version}.tar.gz", "sbom.cdx.json"]
    rows = []
    for name in sorted(names):
        with (directory / name).open("rb") as stream:
            rows.append(f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {name}\n")
    data = "".join(rows).encode("ascii")
    (directory / "SHA256SUMS").write_bytes(data)
    (directory / "SHA256SUMS.sig").write_bytes(key.sign(data))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sign")
    s.add_argument("directory", type=Path)
    s.add_argument("--key-file", type=Path, required=True)
    s.add_argument("--version")
    s.add_argument("--public-key-out", type=Path)
    p = sub.add_parser("pep440")
    p.add_argument("tag")
    a = sub.add_parser("agent-version")
    a.add_argument("image_tag")
    q = sub.add_parser("is-prerelease")
    q.add_argument("tag")
    k = sub.add_parser("public-key")
    k.add_argument("key_file", type=Path)
    k.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("check-versions")
    c.add_argument("image_tag")
    c.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    try:
        if args.command == "pep440":
            print(pep440_from_tag(args.tag))
        elif args.command == "agent-version":
            print(agent_version(args.image_tag))
        elif args.command == "public-key":
            args.out.write_bytes(public_pem(args.key_file.read_bytes()))
        elif args.command == "check-versions":
            problems = check_versions(args.root, args.image_tag)
            for line in problems:
                print(line, file=sys.stderr)
            return 1 if problems else 0
        elif args.command == "is-prerelease":
            return 0 if is_prerelease(args.tag) else 1
        else:
            pem = args.key_file.read_bytes()
            sign(args.directory, pem, args.version)
            if args.public_key_out:
                args.public_key_out.write_bytes(public_pem(pem))
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
