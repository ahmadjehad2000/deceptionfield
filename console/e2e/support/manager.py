"""Support for the console end-to-end journey.

start  Make a throwaway Postgres database, migrate, run `setup --first-run`, start the manager on a free port and
       print one JSON line {"port", "code", "plan_port", "agent"}. When `go` is on PATH the agent for this host is
       built into an agent download directory first (`agent` is true), so the console can show install commands.
       Everything is removed again when stdin closes or on SIGTERM/SIGINT.
trip   Deliver one observation the way a network sensor does: sync with the sensor key, then post an event for the
       placement served at --path to /wire/events/. No endpoint exists for this in the product; it is the wire.

Postgres comes from DF_TEST_PG_HOST/PORT/USER/PASSWORD, the same variables the pytest suite uses.

The manager runs through MANAGER, a launcher with two test-only overrides that exist nowhere in the product:
DF_E2E_PLAN_PORT replaces deploykit.PORT as the plan's listener port (so an agent never collides with a sensor or
another run on this machine), and DF_E2E_AGENT_DIR replaces settings.AGENT_DIR (where the manager serves agent
binaries and SHA256SUMS from). tests/test_agent_e2e.py and tests/test_agent_install_e2e.py use the same helpers.
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PG = {
    "host": os.environ.get("DF_TEST_PG_HOST", "localhost"),
    "port": int(os.environ.get("DF_TEST_PG_PORT", "5432")),
    "user": os.environ.get("DF_TEST_PG_USER", "postgres"),
    "password": os.environ.get("DF_TEST_PG_PASSWORD", "postgres"),
}
CLI = "import sys; from deceptionfield.cli import main; sys.argv[0] = 'deceptionfield'; main()"
# The manager command with the test-only overrides described above. The assertion fails loudly if
# deploykit._manifest stops taking its port from that default, instead of silently testing the default port.
MANAGER = """
import os, sys
from pathlib import Path
os.environ["DECEPTIONFIELD_CONFIG"] = sys.argv[sys.argv.index("--config") + 1]
os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"
import django
django.setup()
from django.conf import settings
from deceptionfield import deploykit
if os.environ.get("DF_E2E_PLAN_PORT"):
    assert deploykit._manifest.__defaults__ == (deploykit.PORT, False), deploykit._manifest.__defaults__
    deploykit._manifest.__defaults__ = (int(os.environ["DF_E2E_PLAN_PORT"]), False)
if os.environ.get("DF_E2E_AGENT_DIR"):
    settings.AGENT_DIR = Path(os.environ["DF_E2E_AGENT_DIR"])
from deceptionfield.cli import main
sys.argv[0] = "deceptionfield"
main()
"""
AGENT_NAMES = ("deceptionfield-agent-windows-amd64.exe", "deceptionfield-agent-linux-amd64",
               "deceptionfield-agent-linux-arm64", "deceptionfield-agent-darwin-arm64",
               "deceptionfield-agent-darwin-amd64")


def admin_connection():
    import psycopg

    return psycopg.connect(dbname="postgres", autocommit=True, connect_timeout=10, **PG)


_given: set = set()  # The system may give a closed port again, and two decoys of one plan would then fight for it.


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in _given:
            _given.add(port)
            return port


def write_config(directory: Path, database: str) -> Path:
    (directory / "manager.key").write_text(secrets.token_urlsafe(48) + "\n")
    (directory / "pg.pass").write_text(PG["password"] + "\n")
    config = directory / "manager.toml"
    # A JSON string is also a valid TOML basic string, so values from the environment are escaped.
    config.write_text(
        'secret_file = "manager.key"\n[postgres]\n'
        f"name = {json.dumps(database)}\nuser = {json.dumps(PG['user'])}\npassword_file = \"pg.pass\"\n"
        f"host = {json.dumps(PG['host'])}\nport = {PG['port']}\n"
    )
    return config


def tail(text: str, lines: int = 25) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def cli(config: Path, *args: str):
    result = subprocess.run([sys.executable, "-c", CLI, "--config", str(config), *args], cwd=REPO,
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if result.returncode:
        raise SystemExit(f"deceptionfield {args[0]} failed with {result.returncode}:\n{tail(result.stderr)}")
    return result


def wait_for(port: int, process: subprocess.Popen, log: Path):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SystemExit(f"manager exited with {process.returncode}:\n{tail(log.read_text(errors='replace'))}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/setup", timeout=2) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    raise SystemExit(f"manager did not answer within 60 seconds:\n{tail(log.read_text(errors='replace'))}")


def build_agent_dir(directory: Path, go: str) -> Path:
    """Fill directory the way the image's agent download directory is filled: the agent built for this host under
    its release name, the other four names as empty placeholders (only the host's binary is ever downloaded), and
    a SHA256SUMS listing all five. Returns the host binary's path."""
    env = json.loads(subprocess.run([go, "env", "-json", "GOOS", "GOARCH"], capture_output=True, text=True,
                                    check=True, stdin=subprocess.DEVNULL).stdout)
    host = f"deceptionfield-agent-{env['GOOS']}-{env['GOARCH']}" + (".exe" if env["GOOS"] == "windows" else "")
    if host not in AGENT_NAMES:
        raise SystemExit(f"no agent release is built for this host ({host})")
    directory.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([go, "build", "-o", str(directory / host), "./cmd/deceptionfield-agent"],
                            cwd=REPO / "agent", capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if result.returncode:
        raise SystemExit(f"go build failed:\n{tail(result.stderr)}")
    for name in AGENT_NAMES:
        if name != host:
            (directory / name).write_bytes(b"")
    write_sums(directory)
    return directory / host


def write_sums(directory: Path):
    """SHA256SUMS for the five agent names in directory, as sha256sum writes it."""
    lines = (f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n" for name in AGENT_NAMES)
    (directory / "SHA256SUMS").write_text("".join(lines))


def launch(config: Path, port: int, log: Path, plan_port: int | None = None, agent_dir: Path | None = None):
    """Start the manager on port through MANAGER, its output going to log."""
    env = dict(os.environ)
    # A value inherited from the caller's environment must not leak in when the caller passes None.
    env.pop("DF_E2E_PLAN_PORT", None)
    env.pop("DF_E2E_AGENT_DIR", None)
    if plan_port is not None:
        env["DF_E2E_PLAN_PORT"] = str(plan_port)
    if agent_dir is not None:
        env["DF_E2E_AGENT_DIR"] = str(agent_dir)
    with log.open("wb") as sink:
        return subprocess.Popen([sys.executable, "-c", MANAGER, "--config", str(config), "manager", "--port", str(port)],
                                cwd=REPO, env=env, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)


def start():
    stop = threading.Event()
    for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
    # EOF on stdin means the parent has finished, or died: either way clean up.
    threading.Thread(target=lambda: (sys.stdin.read(), stop.set()), daemon=True).start()

    database = "df_e2e_" + secrets.token_hex(4)
    directory = Path(tempfile.mkdtemp(prefix="df-e2e-"))
    manager = None
    created = False
    try:
        with admin_connection() as connection:
            connection.execute(f'CREATE DATABASE "{database}"')
        created = True
        config = write_config(directory, database)
        cli(config, "migrate")
        cli(config, "setup", "--first-run")
        code = cli(config, "setup-code").stdout.strip()
        go = shutil.which("go")
        agent_dir = directory / "agent" if go else None
        if agent_dir is not None:
            build_agent_dir(agent_dir, go)
        port, plan_port = free_port(), free_port()
        log = directory / "manager.log"
        manager = launch(config, port, log, plan_port, agent_dir)
        wait_for(port, manager, log)
        print(json.dumps({"port": port, "code": code, "plan_port": plan_port, "agent": agent_dir is not None}),
              flush=True)
        stop.wait()
    finally:
        if manager is not None:
            manager.terminate()
            try:
                manager.wait(timeout=15)
            except subprocess.TimeoutExpired:
                manager.kill()
                manager.wait()
        if created:
            with admin_connection() as connection:
                connection.execute(f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)')
        shutil.rmtree(directory, ignore_errors=True)


def post(url: str, key: str, body: dict):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.load(response)


def trip(url: str, key_file: Path, path: str):
    key = key_file.read_text().strip()
    # What a sensor reports about itself. Its web listener is the kit's, on port 18721.
    sync = post(f"{url}/wire/sync/", key, {
        "contract": 3, "backlog": 0, "stored": None, "ack": None, "loss": None, "gaps": [],
        "listeners": {"web": {"ready": True, "actual": None, "port": 18721, "reason": ""}}, "reached": {}})
    manifest = sync["manifest"]
    placement = next(p for p in manifest["placements"] if p["path"] == path)
    event = {"version": 1, "id": str(uuid.uuid4()), "revision": sync["revision"],
             "observed": datetime.now(timezone.utc).isoformat(), "listener": placement["listener"],
             "peer": "203.0.113.50", "placement": placement["id"], "action": "GET", "outcome": "served"}
    accepted = post(f"{url}/wire/events/", key, {"events": [event]})["accepted"]
    print(f"trip: {len(accepted)} observation accepted for {path}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("start")
    send = commands.add_parser("trip")
    send.add_argument("--url", required=True)
    send.add_argument("--key-file", required=True, type=Path)
    send.add_argument("--path", required=True)
    args = parser.parse_args()
    if args.action == "start":
        start()
    else:
        trip(args.url.rstrip("/"), args.key_file, args.path)


if __name__ == "__main__":
    main()
