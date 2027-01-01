"""The offline signature of the agents (scripts/release-key.sh): what it accepts, and that it builds what the image does."""
import base64
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "release-key.sh"
pytestmark = pytest.mark.skipif(not shutil.which("openssl") or not shutil.which("sh"), reason="needs openssl and sh")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "agent/internal/update").mkdir(parents=True), (root / "keys").mkdir()
    shutil.copy(ROOT / "Dockerfile", root)
    for name in ("mine", "other"):
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", tmp_path / f"{name}.pem"], check=True)
    public = subprocess.run(["openssl", "pkey", "-in", tmp_path / "mine.pem", "-pubout", "-outform", "DER"],
                            check=True, capture_output=True).stdout[-32:]
    (root / "agent/internal/update/release.keys").write_text("# a comment\n" + base64.b64encode(public).decode() + "\r\n")
    (root / "keys/agent-SHA256SUMS").write_text("ab" * 32 + "  deceptionfield-agent-linux-amd64\n")
    (root / "keys/agent-VERSION").write_text("0.2.6\n")
    return root


def run(repo, *args):
    done = subprocess.run(["sh", str(SCRIPT), *map(str, args)], env={"PATH": __import__("os").environ["PATH"], "DF_ROOT": str(repo)},
                          capture_output=True, text=True, timeout=30)
    return done.returncode, done.stdout + done.stderr


def test_only_a_list_signed_with_the_built_in_key_for_this_version_passes(repo):
    assert run(repo, "check", "0.2.6")[0] == 1  # Not signed yet.
    code, said = run(repo, "sign", repo.parent / "other.pem")
    assert code == 1 and "is not signed with a key in" in said
    assert run(repo, "sign", repo.parent / "mine.pem")[0] == 0
    assert run(repo, "check", "0.2.6")[0] == 0
    code, said = run(repo, "check", "0.2.7")
    assert code == 1 and "are 0.2.6, not 0.2.7" in said
    (repo / "keys/agent-SHA256SUMS").write_text("cd" * 32 + "  deceptionfield-agent-linux-amd64\n")
    assert run(repo, "check", "0.2.6")[0] == 1


def test_either_of_two_keys_signs_and_one_taken_off_the_list_does_not(repo):
    """0.2.7, gap 49: a second key for the day the first is lost, and what to do when one is stolen."""
    public = subprocess.run(["openssl", "pkey", "-in", repo.parent / "other.pem", "-pubout", "-outform", "DER"],
                            check=True, capture_output=True).stdout[-32:]
    listed = repo / "agent/internal/update/release.keys"
    first = listed.read_text()
    listed.write_text(first + base64.b64encode(public).decode() + "\n")
    for name in ("mine", "other"):
        assert run(repo, "sign", repo.parent / f"{name}.pem")[0] == 0 and run(repo, "check", "0.2.6")[0] == 0
    listed.write_text("# a comment\n" + base64.b64encode(public).decode() + "\n")  # "mine" was stolen.
    assert run(repo, "check", "0.2.6")[0] == 0
    assert run(repo, "sign", repo.parent / "mine.pem")[0] == 1


def test_it_builds_the_agents_as_the_image_does():
    wanted = re.compile(r"go build -trimpath\s*\\?\s*-ldflags \"-s -w -X main\.version=\$\w+\"")
    systems = "windows/amd64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64"
    for name in ("Dockerfile", "scripts/release-key.sh"):
        text = (ROOT / name).read_text("utf-8")
        assert wanted.search(text) and systems in text and "CGO_ENABLED=0" in text, name
