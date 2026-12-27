import importlib.util
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from deceptionfield.updates import verify_release

_spec = importlib.util.spec_from_file_location("sign_release", Path(__file__).parent.parent / "scripts" / "sign_release.py")
sign_release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sign_release)

VERSION = "0.3.0a0"
MEMBERS = [f"deceptionfield-{VERSION}-py3-none-any.whl", f"deceptionfield-{VERSION}.tar.gz", "sbom.cdx.json"]


@pytest.fixture
def keys(tmp_path):
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub = tmp_path / "release.pub"
    pub.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    return private, pub


@pytest.fixture
def release(tmp_path):
    directory = tmp_path / "rel"
    directory.mkdir()
    for name in MEMBERS:
        (directory / name).write_bytes(f"content of {name}".encode())
    return directory


def test_signed_release_verifies(release, keys):
    private, pub = keys
    sign_release.sign(release, private)
    rows = (release / "SHA256SUMS").read_text().splitlines()
    assert [row.split("  ", 1)[1] for row in rows] == sorted(MEMBERS)
    verify_release(release, pub, VERSION)


def test_tampered_wheel_is_rejected(release, keys):
    private, pub = keys
    sign_release.sign(release, private)
    wheel = release / MEMBERS[0]
    data = bytearray(wheel.read_bytes())
    data[0] ^= 1
    wheel.write_bytes(bytes(data))
    with pytest.raises(ValueError, match="Digest mismatch"):
        verify_release(release, pub, VERSION)


def test_signed_list_is_the_list_the_release_workflow_writes(release, keys):
    """The release workflow writes SHA256SUMS with `sha256sum WHEEL SDIST sbom.cdx.json` and signs it with cosign;
    when the Ed25519 key is configured it then calls sign() and requires the same bytes (release.yml, publish)."""
    import hashlib
    private, _ = keys
    sign_release.sign(release, private, VERSION)
    workflow = "".join(f"{hashlib.sha256((release / name).read_bytes()).hexdigest()}  {name}\n" for name in MEMBERS)
    assert (release / "SHA256SUMS").read_bytes() == workflow.encode()
    command = 'sha256sum "deceptionfield-${VERSION}-py3-none-any.whl" "deceptionfield-${VERSION}.tar.gz" sbom.cdx.json > SHA256SUMS'
    assert command in (Path(__file__).parent.parent / ".github" / "workflows" / "release.yml").read_text("utf-8")


def test_missing_member_refuses_to_sign(release, keys):
    (release / "sbom.cdx.json").unlink()
    with pytest.raises(FileNotFoundError):
        sign_release.sign(release, keys[0], version=VERSION)


@pytest.mark.parametrize("tag,expected", [
    ("v0.3.0", "0.3.0"),
    ("v0.3.0-alpha.0", "0.3.0a0"),
    ("v0.4.3-beta.2", "0.4.3b2"),
    ("v0.3.0-rc.11", "0.3.0rc11"),
    ("v0.2.5-hotfix", "0.2.5.post1"),
    ("v0.2.5-hotfix.2", "0.2.5.post2"),
    ("v0.2.6-hf", "0.2.6.post1"),
    ("v0.2.6-hf.2", "0.2.6.post2"),
])
def test_pep440_from_tag(tag, expected):
    assert sign_release.pep440_from_tag(tag) == expected and sign_release.tag_from_pep440(expected) == tag


@pytest.mark.parametrize("tag", ["0.3.0", "v0.3", "v0.3.0-gamma.1", "v0.3.0-alpha", "v0.3.0-alpha.0.1", "v0.2.5-hotfix.1", "v0.2.5-hotfix1", "v0.2.6-hotfix", "v0.2.5-hf", "v0.2.6-hf.1", ""])
def test_pep440_rejects_bad_tags(tag):
    with pytest.raises(ValueError):
        sign_release.pep440_from_tag(tag)


def test_is_prerelease():
    assert sign_release.is_prerelease("v0.3.0-rc.1")
    assert not sign_release.is_prerelease("v0.3.0")
    assert not sign_release.is_prerelease("v0.2.5-hotfix")  # It becomes the latest release.
    assert not sign_release.is_prerelease("v0.2.6-hf")


def test_cli_sign_writes_verifiable_public_key(release, keys, tmp_path):
    private, _ = keys
    keyfile = tmp_path / "key.pem"
    keyfile.write_bytes(private)
    out = release / "release.pub"
    assert sign_release.main(["sign", str(release), "--key-file", str(keyfile), "--version", VERSION, "--public-key-out", str(out)]) == 0
    verify_release(release, out, VERSION)


def test_cli_sign_missing_member_exits_2(release, keys, tmp_path, capsys):
    keyfile = tmp_path / "key.pem"
    keyfile.write_bytes(keys[0])
    (release / "sbom.cdx.json").unlink()
    assert sign_release.main(["sign", str(release), "--key-file", str(keyfile), "--version", VERSION]) == 2
    assert not (release / "SHA256SUMS.sig").exists()


def test_cli_is_prerelease_exit_codes():
    assert sign_release.main(["is-prerelease", "v0.3.0-alpha.0"]) == 0
    assert sign_release.main(["is-prerelease", "v0.3.0"]) == 1
    assert sign_release.main(["is-prerelease", "bogus"]) == 2


def test_cli_pep440_prints(capsys):
    assert sign_release.main(["pep440", "v0.3.0-rc.1"]) == 0
    assert capsys.readouterr().out.strip() == "0.3.0rc1"


@pytest.mark.parametrize("version,tag", [("0.3.0a0", "v0.3.0-alpha.0"), ("0.4.0b3", "v0.4.0-beta.3"), ("0.3.0rc1", "v0.3.0-rc.1"), ("0.3.0", "v0.3.0")])
def test_tag_from_pep440_round_trips(version, tag):
    assert sign_release.tag_from_pep440(version) == tag
    assert sign_release.pep440_from_tag(tag) == version


def test_tag_from_pep440_rejects_unknown():
    with pytest.raises(ValueError):
        sign_release.tag_from_pep440("0.3.0.dev1")


def _version_tree(root, install="0.3.0-alpha.0", compose="0.3.0-alpha.0", env="0.3.0-alpha.0"):
    (root / "deploy").mkdir()
    (root / "install.sh").write_text(f"DF_VERSION=${{DF_VERSION:-{install}}}\n")
    (root / "deploy" / "compose.yaml").write_text(f"image: x:${{DF_VERSION:-{compose}}}\nimage: y:${{DF_VERSION:-{compose}}}\n")
    (root / "deploy" / ".env.example").write_text(f"DF_VERSION={env}\n")


def test_check_versions_consistent(tmp_path):
    _version_tree(tmp_path)
    assert sign_release.check_versions(tmp_path, "0.3.0-alpha.0") == []
    assert sign_release.main(["check-versions", "0.3.0-alpha.0", "--root", str(tmp_path)]) == 0


@pytest.mark.parametrize("where", ["install", "compose", "env"])
def test_check_versions_reports_each_mismatch(tmp_path, where):
    _version_tree(tmp_path, **{where: "0.1.9"})
    problems = sign_release.check_versions(tmp_path, "0.3.0-alpha.0")
    assert problems and all("0.1.9" in p for p in problems)
    assert sign_release.main(["check-versions", "0.3.0-alpha.0", "--root", str(tmp_path)]) == 1


def test_check_versions_missing_file_is_a_mismatch(tmp_path):
    _version_tree(tmp_path)
    (tmp_path / "deploy" / ".env.example").unlink()
    assert any(".env.example" in p for p in sign_release.check_versions(tmp_path, "0.3.0-alpha.0"))


def test_repo_versions_match_pyproject():
    import tomllib
    root = Path(__file__).parent.parent
    version = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    tag = sign_release.tag_from_pep440(version)
    assert sign_release.check_versions(root, tag[1:]) == []


def test_cli_public_key_matches_signing_key(keys, tmp_path):
    private, pub = keys
    keyfile = tmp_path / "key.pem"
    keyfile.write_bytes(private)
    out = tmp_path / "derived.pub"
    assert sign_release.main(["public-key", str(keyfile), "--out", str(out)]) == 0
    assert out.read_bytes() == pub.read_bytes()
