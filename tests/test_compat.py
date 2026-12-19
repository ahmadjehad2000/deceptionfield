"""Naming: the app label and tables, the config variable, release file names and spelling."""
import hashlib
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.apps import apps
from django.core.management import call_command

ROOT = Path(__file__).resolve().parent.parent


def test_app_label_and_tables_carry_the_product_name():
    from deceptionfield.models import Site

    assert apps.get_app_config("deceptionfield").name == "deceptionfield"
    assert Site._meta.db_table == "deceptionfield_site"
    assert {m._meta.db_table.split("_", 1)[0] for m in apps.get_app_config("deceptionfield").get_models()} == {
        "deceptionfield"}


@pytest.mark.django_db
def test_no_pending_migrations():
    call_command("makemigrations", "--check", "--dry-run")


def test_config_env(monkeypatch, tmp_path):
    from django.core.exceptions import ImproperlyConfigured

    from deceptionfield.settings import config_path

    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(tmp_path / "manager.toml"))
    assert config_path() == (tmp_path / "manager.toml").resolve()
    monkeypatch.delenv("DECEPTIONFIELD_CONFIG")
    with pytest.raises(ImproperlyConfigured):
        config_path()


def make_release(directory: Path, prefix: str, version: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pub = directory / "trusted.pub"
    pub.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    rows = []
    for name in (f"{prefix}-{version}-py3-none-any.whl", f"{prefix}-{version}.tar.gz", "sbom.cdx.json"):
        (directory / name).write_bytes(name.encode())
        rows.append(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n")
    sums = "".join(rows).encode()
    (directory / "SHA256SUMS").write_bytes(sums)
    (directory / "SHA256SUMS.sig").write_bytes(key.sign(sums))
    return pub


def test_verify_release_names(tmp_path):
    from deceptionfield.updates import verify_release

    for version in ("0.2.2", "0.3.0rc1", "1.0.0"):
        directory = tmp_path / version
        verify_release(directory, make_release(directory, "deceptionfield", version), version)
    wrong = tmp_path / "wrong"
    with pytest.raises(ValueError):
        verify_release(wrong, make_release(wrong, "other", "0.2.2"), "0.2.2")


def test_no_misspelling():
    needle = "decei" + "ption"
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    hits = []
    for rel in filter(None, listed.decode().split("\0")):
        scoped = rel.startswith(("deceptionfield/", "assets/")) or rel == "README.md" or (
            rel.startswith("docs/") and not rel.startswith("docs/internal"))
        path = ROOT / rel
        if not scoped or not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        if needle in raw.decode("utf-8", "ignore").lower():
            hits.append(rel)
    assert not hits, hits
