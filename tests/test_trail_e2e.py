"""A trail walked from end to end: a real manager and a real agent. Somebody guesses their way into its Telnet decoy,
reads a note there, and signs in to its SSH decoy with what it says."""
import json
import os
import re
import shutil
import socket
import subprocess
import time

import pytest

from agent_e2e import SLUG, running_manager, support
from test_endpoint_e2e import agent_binary  # noqa: F401

pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(not all(map(shutil.which, ("go", "ssh", "sshpass"))), reason="needs go, ssh and sshpass")]
PLAN = """schema_version: 1
site: trail
sensor: x
assets: {{}}
placements: []
listeners:
{}
"""


def talk(port, *lines, wait=6):
    """What the Telnet decoy says to these lines, each typed when it has answered the last."""
    said = b""
    with socket.create_connection(("127.0.0.1", port), 5) as c:
        c.settimeout(0.7)
        for line in lines:
            try:
                while True:
                    said += c.recv(65536) or b""
                    if re.search(rb"(login: |Password: |[#$] )$", said):
                        break
            except TimeoutError:
                pass
            c.sendall(line.encode() + b"\r\n")
        try:
            while more := c.recv(65536):
                said += more
        except TimeoutError:
            pass
    return said.decode("utf-8", "replace")


def until(what, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if got := what():
            return got
        time.sleep(0.4)
    raise AssertionError("it did not happen in time")


def test_a_note_in_one_decoy_opens_the_next(agent_binary, tmp_path):  # noqa: F811
    (tmp_path / "m").mkdir()
    telnet, ssh = support.free_port(), support.free_port()
    with running_manager(tmp_path / "m") as m:
        api, running = m["api"], []
        try:
            plan = tmp_path / "plan.yaml"
            plan.write_text(PLAN.format(f"  - {{id: shell, protocol: telnet, port: {telnet}}}\n  - {{id: ssh, protocol: ssh, port: {ssh}}}"))
            token = support.cli(m["config"], "enroll-token", SLUG, "endpoint", "--out", "-", "--starts-with", str(plan)).stdout.strip()
            subprocess.run([str(agent_binary), "enroll", "--manager", m["url"], "--dir", str(tmp_path / "a"), "--bind", "127.0.0.1"], check=True,
                           env={**os.environ, "DF_ENROLL_TOKEN": token}, capture_output=True)
            running.append(subprocess.Popen([str(agent_binary), "run", "--dir", str(tmp_path / "a")], stdout=open(tmp_path / "log", "wb"), stderr=subprocess.STDOUT))
            leads = until(lambda: [row for row in api.call("GET", f"/api/v1/clients/{SLUG}/deception")["leads"] if row["protocol"] == "ssh"], 25)
            assert leads[0]["decoy"] == "shell" and leads[0]["to_decoy"] == "ssh"

            def note():
                seen = talk(telnet, "root", "admin123", "id", "uname -a", "cat /root/* /usr/local/bin/*.sh /opt/*.sh 2>/dev/null; history", "exit")
                found = re.search(r"([\w-]+)[ /,:]+(?:password )?([a-zA-Z2-9]{15})\b|sshpass -p '(\w{15})' ssh -p \d+ ([\w-]+)@", seen)
                return found and ((found[1], found[2]) if found[1] else (found[4], found[3]))
            user, password = until(note, 60)  # The manager's answer with the lead comes with a later sync.
            # It is the same when they come back, and no password but this one opens the next decoy.
            assert note() == (user, password)
            def shell(secret, command):
                return subprocess.run(["sshpass", "-p", secret, "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o",
                                       "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR", "-p", str(ssh),
                                       f"{user}@127.0.0.1", command], capture_output=True, text=True, timeout=30)
            assert "Permission denied" in shell("admin123", "id").stderr
            got = until(lambda: (r := shell(password, "id; uname -a")).returncode == 0 and r.stdout, 60)
            assert re.match(rf"uid=100[01]\({user}\)", got)
            finding = until(lambda: next((f for f in api.call("GET", f"/api/v1/findings?client={SLUG}")["items"] if f["rule"] == "breadcrumb-followed"), None))
            assert finding["severity"] == "critical" and "read in the decoy shell on " in finding["title"]
            assert password not in json.dumps(finding)
            # A program did all this: it came, read and used it, line by line. The first decoy tells of it when its visitor has left.
            def behind():
                found = api.call("GET", f"/api/v1/incidents?client={SLUG}")["items"]
                return next((i["driver"] for i in found if {"understood", "pace", "weak"} <= {s["kind"] for s in i["driver"]["signs"]}), None)
            driver = until(behind)
            assert driver["verdict"] == "very-likely" and password not in json.dumps(driver)
        finally:
            for a in running:
                a.terminate()
            for a in running:
                a.wait()
