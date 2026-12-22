"""A second run of install.sh, and the Compose files it uses (the MSSP ledger's #13), with a `docker` that only records
how it was called. The real one: tests/install/run.sh."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(os.name == "nt", reason="install.sh is a POSIX shell script")
FAKE = """#!/bin/sh
echo "$PWD|${COMPOSE_FILE-unset}|$*" >> "$CALLS"
"""


@pytest.fixture
def home(tmp_path):
    """A finished install of this release."""
    folder = tmp_path / "home dir"  # With a space, as some home folders have.
    shutil.copytree(ROOT / "deploy", folder)
    shutil.rmtree(folder / "grafana")
    (folder / ".installed").touch()
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin/docker"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    return folder


def run(home, cwd=None, **env):
    return subprocess.run(["sh", str(ROOT / "install.sh")], capture_output=True, text=True, timeout=60, cwd=cwd, env={
        "PATH": f"{home.parent / 'bin'}:{os.environ['PATH']}", "HOME": str(home.parent), "CALLS": str(home.parent / "calls"),
        "DF_HOME": str(home), **env})


def names(home):
    return {str(p.relative_to(home)) for p in home.rglob("*") if p.is_file()}


def test_compose_runs_in_the_folder_without_naming_a_file(home):
    """`-f compose.yaml` is what left compose.override.yaml out; a relative COMPOSE_FILE in .env works only from there."""
    done = run(home, COMPOSE_FILE="/some/other/project.yaml")
    assert done.returncode == 0, done.stderr
    calls = [line.split("|") for line in (home.parent / "calls").read_text().splitlines()]
    compose = [(cwd, file, args) for cwd, file, args in calls if args.startswith("compose ps")]
    assert compose and all(cwd == str(home) and file == "unset" and " -f " not in args for cwd, file, args in compose)
    assert " -f " not in done.stdout and f'cd "{home}" && docker compose' in done.stdout


def test_a_relative_home_is_the_same_home(home):
    done = run(home, cwd=home.parent, DF_HOME=home.name)
    assert "already installed" in done.stdout and str(home) in done.stdout


def test_an_unchanged_install_is_left_alone_and_nothing_is_said(home):
    before = names(home)
    done = run(home)
    assert names(home) == before and "differs" not in done.stdout and "already installed" in done.stdout


def test_a_changed_file_is_named_and_kept_with_the_new_one_beside_it(home):
    mine = "# mine\n" + (home / "compose.yaml").read_text()
    (home / "compose.yaml").write_text(mine)
    (home / "caddy/Caddyfile").write_text("mine")
    (home / "compose.override.yaml").write_text("services: {}\n")
    (home / "backup.sh").unlink()  # As in an install from a release that had no such file.
    before = names(home)
    for _ in range(2):  # Again: the same answer, no second copy.
        done = run(home)
        assert done.returncode == 0 and "compose.yaml: differs" in done.stdout and "caddy/Caddyfile: differs" in done.stdout
        assert "ingress.conf" not in done.stdout and "DF_UPDATE_FILES=1" in done.stdout
        assert names(home) == before | {"compose.yaml.new", "caddy/Caddyfile.new", "backup.sh"}
    assert (home / "compose.yaml").read_text() == mine
    assert (home / "compose.yaml.new").read_bytes() == (ROOT / "deploy/compose.yaml").read_bytes()


def test_asked_to_it_takes_the_release_files_and_keeps_yours(home):
    (home / "compose.yaml").write_text("mine")
    (home / "compose.override.yaml").write_text("services: {}\n")
    done = run(home, DF_UPDATE_FILES="1")
    assert "compose.yaml: replaced" in done.stdout
    assert (home / "compose.yaml").read_bytes() == (ROOT / "deploy/compose.yaml").read_bytes()
    (kept,) = home.glob("compose.yaml.old-*")
    assert kept.read_text() == "mine" and (home / "compose.override.yaml").read_text() == "services: {}\n"
    assert not list(home.glob("*.new"))


def test_without_the_release_files_nothing_is_changed(home, tmp_path):
    """Piped from a URL there is no checkout; when the download fails the install is as it was, and it says so."""
    alone = tmp_path / "alone.sh"
    shutil.copy(ROOT / "install.sh", alone)
    (home / "compose.yaml").write_text("mine")
    before = names(home)
    done = subprocess.run(["sh", str(alone)], capture_output=True, text=True, timeout=60, env={
        "PATH": f"{home.parent / 'bin'}:{os.environ['PATH']}", "HOME": str(home.parent), "CALLS": str(tmp_path / "calls"),
        "DF_HOME": str(home), "DF_UPDATE_FILES": "1", "DF_DEPLOY_URL": "http://127.0.0.1:9/deploy"})
    assert done.returncode == 0 and "were not compared" in done.stdout
    assert names(home) == before and (home / "compose.yaml").read_text() == "mine"
