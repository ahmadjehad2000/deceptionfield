import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "public-snapshot.sh"
ALLOWLIST = ROOT / "scripts" / "public-allowlist.txt"
CLIENT = "Medical" + " Circles"
NEUTRAL = "deceptionfield maintainers <maintainers@users.noreply.github.com>"


def _bash():
    git = shutil.which("git")
    if git:  # prefer Git's bash on Windows over the WSL launcher
        candidate = Path(git).resolve().parent.parent / "bin" / "bash.exe"
        if candidate.exists():
            return str(candidate)
    return shutil.which("bash")


needs_scanner = pytest.mark.skipif(
    not (shutil.which("gitleaks") or shutil.which("docker")),
    reason="neither gitleaks nor docker available",
)


def _run(script, out, cwd, env=None):
    return subprocess.run(
        [_bash(), Path(script).as_posix(), Path(out).as_posix()],
        capture_output=True, text=True, cwd=cwd, env=env,
    )


def _git(repo, *args, env=None):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env)


def _fixture_repo(tmp_path, extra):
    """A throwaway repo holding the real script and allowlist plus planted files."""
    repo = tmp_path / "src"
    (repo / "scripts").mkdir(parents=True)
    (repo / "deceptionfield").mkdir()
    shutil.copy(SCRIPT, repo / "scripts" / "public-snapshot.sh")
    shutil.copy(ALLOWLIST, repo / "scripts" / "public-allowlist.txt")
    (repo / "deceptionfield" / "settings.py").write_text("X = 1\n")
    for line in ALLOWLIST.read_text().splitlines():  # git archive needs every pathspec to match
        if not line or line.startswith(("#", ":")):
            continue
        placeholder = repo / line / ".keep" if line.endswith("/") else repo / line
        placeholder.parent.mkdir(parents=True, exist_ok=True)
        placeholder.write_text((ROOT / line).read_text() if line == ".gitleaks.toml" else "x\n")  # the scanner reads its settings
    for rel, data in extra.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "fixture")
    return repo


@needs_scanner
def test_snapshot_excludes_private_material(tmp_path):
    out = tmp_path / "snap"
    result = _run(SCRIPT, out, ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    for private in (".evidence", "releases", "dist", "qualification", "deployment", "outputs", "docs/internal"):
        assert not (out / private).exists(), private
    names = [p.name for p in out.rglob("*") if ".git" not in p.relative_to(out).parts]
    assert not [n for n in names if n.startswith("SESSION-")]
    for path in out.rglob("*"):
        if path.is_file() and ".git" not in path.relative_to(out).parts:
            assert CLIENT.lower().encode() not in path.read_bytes().lower(), path
    assert (out / "deceptionfield" / "settings.py").is_file()
    assert len(_git(out, "log", "--oneline").stdout.strip().splitlines()) == 1


@needs_scanner
def test_snapshot_commit_ignores_hostile_git_env(tmp_path):
    out = tmp_path / "snap"
    env = dict(os.environ)
    env.update(
        GIT_AUTHOR_NAME="Hostile", GIT_AUTHOR_EMAIL="me@private.example",
        GIT_COMMITTER_NAME="Hostile", GIT_COMMITTER_EMAIL="me@private.example",
        GIT_AUTHOR_DATE="2001-01-01T00:00:00+0900", GIT_COMMITTER_DATE="2001-01-01T00:00:00+0900",
    )
    result = _run(SCRIPT, out, ROOT, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    fmt = _git(out, "log", "--format=%an <%ae>|%cn <%ce>|%G?|%ad|%cd", "--date=format:%z").stdout.strip()
    assert fmt == f"{NEUTRAL}|{NEUTRAL}|N|+0000|+0000"


@needs_scanner
@pytest.mark.parametrize(
    "rel,data",
    [
        ("deceptionfield/notes.txt", ("see " + "MEDICAL" + "_circles here").encode()),
        ("deceptionfield/notes2.txt", ("a " + "medical" + "-Circles b").encode()),
        ("assets/logo.png", b"\x89PNG\x00\x01" + ("Medical" + " Circles").encode() + b"\x00\xff"),
        ("fonts/x.ttf", b"\x00\x01\x00\x00" + ("decei" + "ption").upper().encode() + b"\x00"),
    ],
)
def test_snapshot_deny_check_catches_variants(tmp_path, rel, data):
    repo = _fixture_repo(tmp_path, {rel: data})
    out = tmp_path / "snap"
    result = _run(repo / "scripts" / "public-snapshot.sh", out, repo)
    assert result.returncode != 0
    assert "deny-listed" in result.stderr


@needs_scanner
def test_snapshot_warns_on_dirty_tree(tmp_path):
    repo = _fixture_repo(tmp_path, {})
    (repo / "deceptionfield" / "settings.py").write_text("X = 2\n")
    out = tmp_path / "snap"
    result = _run(repo / "scripts" / "public-snapshot.sh", out, repo)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "working tree is dirty" in result.stderr


def test_snapshot_refuses_non_empty_out_dir(tmp_path):
    (tmp_path / "x").write_text("x")
    result = _run(SCRIPT, tmp_path, ROOT)
    assert result.returncode != 0
    assert "not empty" in result.stderr


@needs_scanner
def test_snapshot_deny_check_fails_closed_when_grep_errors(tmp_path):
    repo = _fixture_repo(tmp_path, {})
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "grep").write_text("#!/bin/sh\nexit 2\n")
    (stub / "grep").chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = f"{stub.as_posix()}{os.pathsep}{env['PATH']}"
    result = _run(repo / "scripts" / "public-snapshot.sh", tmp_path / "snap", repo, env=env)
    assert result.returncode != 0
    assert "deny check could not run" in result.stderr


def _allowlisted(rel):
    entries = [
        line.strip() for line in ALLOWLIST.read_text().splitlines()
        if line.strip() and not line.startswith(("#", ":"))
    ]
    rel = rel.strip("/").removeprefix("./")
    return any(
        rel == e.rstrip("/") or rel.startswith(e.rstrip("/") + "/") or e.rstrip("/") == "."
        for e in entries
    )


def test_snapshot_covers_every_dockerfile_copy_source():
    missing = []
    for line in (ROOT / "Dockerfile").read_text().splitlines():
        parts = line.split()
        if not parts or parts[0].upper() != "COPY":
            continue
        args = [a for a in parts[1:] if not a.startswith("--")]
        if any(a.startswith("--from=") for a in parts[1:]):
            continue
        for src in args[:-1]:  # the last argument is the destination
            if src != "." and not _allowlisted(src):
                missing.append(src)
    assert not missing, f"Dockerfile COPYs paths the public snapshot omits: {missing}"


def test_agent_in_snapshot_allowlist():
    assert _allowlisted("agent/cmd/deceptionfield-agent/main.go")
