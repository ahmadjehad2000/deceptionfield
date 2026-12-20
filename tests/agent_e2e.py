"""Shared by the agent end-to-end tests: a real manager subprocess on a free port against a throwaway database on
the test Postgres, started through console/e2e/support/manager.py (its launcher and its test-only overrides for
the plan's listener port and the agent download directory), and the manager's HTTP API as the first administrator.
"""
import base64
import contextlib
import ctypes
import hashlib
import hmac
import http.cookiejar
import importlib.util
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest


def totp(secret):
    """The authenticator app's current code for `secret` (RFC 6238), as the setup wizard's admin enters it."""
    mac = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int(time.time() // 30)),
                   hashlib.sha1).digest()
    offset = mac[-1] & 15
    return str((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


REPO = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple"
SLUG = "agent-e2e"
# Privileges the elevated tests need: root on Linux, Administrator on Windows. DF_REQUIRE_PRIVILEGED=1 (the
# privileged CI steps) turns their skip into a failure.
ROOT = sys.platform == "linux" and os.geteuid() == 0
ELEVATED = sys.platform == "win32" and bool(ctypes.windll.shell32.IsUserAnAdmin())
REQUIRE_PRIVILEGED = os.environ.get("DF_REQUIRE_PRIVILEGED") == "1"
# The agent's `documents` folder on this host (agent/internal/filedecoy/locations_*.go), and where a `shared` item
# lands when the agent has no shared_dir. An e2e run must never write a decoy there.
REAL_DOCUMENTS = {"win32": Path(r"C:\Users\Public\Documents"), "linux": Path("/srv/share"),
                  "darwin": Path("/Users/Shared")}.get(sys.platform)

_spec = importlib.util.spec_from_file_location("df_e2e_manager", REPO / "console" / "e2e" / "support" / "manager.py")
support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(support)


def privileged(available, reason):
    """Skip without the privilege, or fail when DF_REQUIRE_PRIVILEGED=1 says this run has it."""
    if not available:
        if REQUIRE_PRIVILEGED:
            pytest.fail(f"DF_REQUIRE_PRIVILEGED=1, but {reason}")
        pytest.skip(reason)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Api:
    """The manager's HTTP API as the first administrator: a session to mint a bearer token, then the token."""

    def __init__(self, url, code):
        self.url = url
        jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        self.headers = {}
        secret = self.call("POST", "/api/v1/setup/admin/app", {"username": "founder"})["secret"]
        # Its recovery codes stand in for the second factor when a test signs in to the console pages.
        self.recovery = self.call("POST", "/api/v1/setup/admin", {"code": code, "username": "founder",
                                                                  "password": PASSWORD, "mfa_code": totp(secret)})["codes"]
        csrf = next(cookie.value for cookie in jar if cookie.name == "csrftoken")
        self.headers = {"X-CSRFToken": csrf}
        token = self.call("POST", "/api/v1/me/tokens", {"name": "agent-e2e"})["token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        self.opener = urllib.request.build_opener()

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.url + path, method=method, headers={
            **self.headers, "Content-Type": "application/json"}, data=None if body is None else json.dumps(body).encode())
        try:
            with self.opener.open(request, timeout=15) as response:
                return None if response.status == 204 else json.load(response)
        except urllib.error.HTTPError as error:
            raise AssertionError(f"{method} {path} -> {error.code}: {error.read()[:500]!r}") from None


def e2e_plan(template, endpoint_items=()):
    """The plan an e2e manager saves: the template's network items and endpoint_items, never the template's endpoint
    items, which an agent without a shared_dir would write into REAL_DOCUMENTS. Each endpoint item must be `shared`,
    for an agent whose shared_dir the test points at a temporary folder."""
    for item in endpoint_items:
        if item.get("surface") != "endpoint" or item.get("location") != "shared":
            raise ValueError(f"an e2e endpoint item must be in the temporary `shared` folder: {item}")
    return [*(item for item in template if item.get("surface", "network") == "network"), *endpoint_items]


def _decoys_in_real_documents(names):
    if REAL_DOCUMENTS is None:
        return set()
    return {name for name in names if (REAL_DOCUMENTS / name).exists()}


@contextlib.contextmanager
def running_manager(directory, agent_dir=None, endpoint_items=(), extra_config=""):
    """A migrated manager on a free port with client SLUG and its saved plan (e2e_plan: the template's network items
    and endpoint_items): yields its url, config, API session, plan items, the plan's listener port and log.
    extra_config is TOML appended to the manager's config (whole tables, such as destination_profiles). The
    database is dropped and the process stopped afterwards, and the run fails if a decoy file named in the template
    or endpoint_items has appeared in REAL_DOCUMENTS."""
    database = "df_agent_e2e_" + secrets.token_hex(4)
    process = None
    with support.admin_connection() as connection:
        connection.execute(f'CREATE DATABASE "{database}"')
    try:
        config = support.write_config(directory, database)
        if extra_config:
            with config.open("a", encoding="utf-8") as stream:
                stream.write("\n" + extra_config)
        support.cli(config, "migrate")
        support.cli(config, "setup", "--first-run")
        code = support.cli(config, "setup-code").stdout.strip()
        port, listener_port = support.free_port(), support.free_port()
        log = directory / "manager.log"
        process = support.launch(config, port, log, listener_port, agent_dir)
        try:
            support.wait_for(port, process, log)
        except SystemExit as failure:
            pytest.fail(str(failure))
        url = f"http://127.0.0.1:{port}"
        api = Api(url, code)
        api.call("POST", "/api/v1/clients", {"slug": SLUG, "name": "Agent E2E", "profile": {
            "industry": "healthcare", "size": "11-50", "environment": ["windows-ad", "m365"]}})
        template = api.call("GET", f"/api/v1/clients/{SLUG}/plan")["items"]
        names = {item["filename"] for item in [*template, *endpoint_items] if item.get("surface") == "endpoint"}
        before = _decoys_in_real_documents(names)
        items = e2e_plan(template, endpoint_items)
        assert api.call("PUT", f"/api/v1/clients/{SLUG}/plan", {"items": items})["saved"]
        yield {"url": url, "config": config, "api": api, "items": items, "port": listener_port, "log": log}
        written = _decoys_in_real_documents(names) - before
        assert not written, f"an e2e run wrote decoys into {REAL_DOCUMENTS}: {sorted(written)}"
    finally:
        if process is not None:
            stop(process)
        with support.admin_connection() as connection:
            connection.execute(f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)')


def fetch(port, path):
    """The body the agent's listener serves for path, or None when it refuses (not 200, or no connection)."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
            return response.read().decode()
    except (urllib.error.URLError, ConnectionError, TimeoutError):
        return None


def restricted(items):
    return next(item for item in items if item["audience"] == "restricted")


def trip_test(manager, process, tail, since, started, limit=60):
    """Request the restricted item from the running agent until it is served, then poll the trip test until it
    passes or limit seconds after started. Returns (served body, last trip-test answer, elapsed seconds)."""
    item = restricted(manager["items"])
    trip = served = None
    while time.monotonic() - started < limit:
        assert process.poll() is None, f"agent exited with {process.returncode}:\n{tail()}"
        if served is None:
            served = fetch(manager["port"], item["path"])
        else:
            trip = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/trip-test?since="
                                       + urllib.request.quote(since.isoformat()))
            if trip["status"] == "passed":
                break
        time.sleep(0.5)
    return served, trip, time.monotonic() - started
