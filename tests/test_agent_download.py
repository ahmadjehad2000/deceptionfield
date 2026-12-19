"""The agent download endpoint: a fixed set of names, never a path chosen by the request."""
import pytest
from django.test import Client as HttpClient
from django.test import override_settings

from deceptionfield import agentdownload

BINARIES = [
    "deceptionfield-agent-windows-amd64.exe",
    "deceptionfield-agent-linux-amd64",
    "deceptionfield-agent-linux-arm64",
    "deceptionfield-agent-darwin-arm64",
    "deceptionfield-agent-darwin-amd64",
]


@pytest.fixture
def agent_dir(tmp_path):
    for name in BINARIES:
        (tmp_path / name).write_bytes(b"bin-" + name.encode())
    (tmp_path / "SHA256SUMS").write_text(
        "".join(f"{i:064x}  {name}\n" for i, name in enumerate(BINARIES)), "utf-8"
    )
    (tmp_path / "secret.txt").write_text("secret", "utf-8")
    with override_settings(AGENT_DIR=tmp_path):
        yield tmp_path


def test_serves_known_binary(agent_dir):
    r = HttpClient().get("/agent/download/deceptionfield-agent-linux-amd64")
    assert r.status_code == 200
    assert r["Content-Type"] == "application/octet-stream"
    assert r["Cache-Control"] == "no-store"
    assert b"".join(r.streaming_content) == b"bin-deceptionfield-agent-linux-amd64"


def test_head_is_allowed_and_post_is_not(agent_dir):
    name = "/agent/download/deceptionfield-agent-linux-amd64"
    assert HttpClient().head(name).status_code == 200
    assert HttpClient().post(name).status_code == 405


def test_serves_checksums_as_text(agent_dir):
    r = HttpClient().get("/agent/download/SHA256SUMS")
    assert r.status_code == 200
    assert r["Content-Type"].startswith("text/plain")
    assert r["Cache-Control"] == "no-store"
    assert b"deceptionfield-agent-linux-amd64" in b"".join(r.streaming_content)


def test_unknown_name_404(agent_dir):
    assert HttpClient().get("/agent/download/secret.txt").status_code == 404


@pytest.mark.parametrize("path", [
    "/agent/download/../settings.py",
    "/agent/download/..%2Fsettings.py",
    "/agent/download/SHA256SUMS/../x",
])
def test_traversal_404(agent_dir, path):
    assert HttpClient().get(path).status_code == 404


def test_missing_file_404(agent_dir):
    (agent_dir / "deceptionfield-agent-linux-arm64").unlink()
    assert HttpClient().get("/agent/download/deceptionfield-agent-linux-arm64").status_code == 404


def test_checksums_none_when_incomplete(agent_dir):
    lines = (agent_dir / "SHA256SUMS").read_text().splitlines()[:-1]
    (agent_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", "utf-8")
    assert agentdownload.checksums() is None


def test_checksums_none_when_absent(agent_dir):
    (agent_dir / "SHA256SUMS").unlink()
    assert agentdownload.checksums() is None


def test_checksums_parses_all_five(agent_dir):
    sums = agentdownload.checksums()
    assert sorted(sums) == sorted(BINARIES)
    assert sums["deceptionfield-agent-linux-amd64"] == f"{1:064x}"
