"""The decoys as the most common scanner sees them: `nmap -sV` has to name the server that each claims to be."""
import json
import os
import re
import shutil
import subprocess
import sys
import time

import pytest

from agent_e2e import SLUG, running_manager, support
from test_endpoint_e2e import agent_binary  # noqa: F401
from test_trail_e2e import PLAN, until

pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(not all(map(shutil.which, ("go", "nmap"))) or sys.platform == "win32", reason="needs go and nmap")]
PATIENCE = 50  # Seconds for a scan. It takes the slowest of these 20.
# Protocol: what nmap's line says of it. Of the others, older versions of nmap know too little on a port that is not
# their usual one; what those answer is compared word for word in agent/internal/listener/webserver_test.go.
# Each install draws its own identity, so a line takes every system it may claim: a Debian runs MariaDB. And on a port
# that is not 443 nmap calls a real Apache with TLS plain "http" too (measured against httpd 2.4).
NAMED = {
    "http": r"http .*(nginx|Apache httpd|IIS)", "https": r"http .*(nginx|Apache httpd|IIS)", "telnet": r"telnet .*Linux telnetd", "ssh": r"ssh .*OpenSSH",
    "ftp": r"ftp .*(vsftpd|Microsoft ftpd)", "mysql": r"mysql .*(MySQL 8|MariaDB)", "postgres": r"postgresql .*PostgreSQL DB", "rdp": r"ms-wbt-server .*Microsoft Terminal Services",
    "vnc": r"vnc .*VNC", "smtp": r"smtp .*(Postfix|Exim|Microsoft)", "pop3": r"pop3 .*Dovecot", "ipp": r"ipp .*CUPS", "comfyui": r"http .*aiohttp", "tr069": r"http .*RomPager",
}


def test_nmap_names_each_decoy_as_what_it_claims_to_be(agent_binary, tmp_path):  # noqa: F811
    (tmp_path / "m").mkdir()
    ports = {name: support.free_port() for name in NAMED}
    with running_manager(tmp_path / "m") as m:
        plan = tmp_path / "plan.yaml"
        plan.write_text(PLAN.format("\n".join(f"  - {{id: {name}, protocol: {name}, port: {port}}}" for name, port in ports.items())))
        token = support.cli(m["config"], "enroll-token", SLUG, "endpoint", "--out", "-", "--starts-with", str(plan)).stdout.strip()
        subprocess.run([str(agent_binary), "enroll", "--manager", m["url"], "--dir", str(tmp_path / "a"), "--bind", "127.0.0.1"], check=True,
                       env={**os.environ, "DF_ENROLL_TOKEN": token}, capture_output=True)
        agent = subprocess.Popen([str(agent_binary), "run", "--dir", str(tmp_path / "a")], stdout=open(tmp_path / "log", "wb"), stderr=subprocess.STDOUT)
        try:
            def up():
                out = subprocess.run(["nmap", "-Pn", "-sT", "-p", ",".join(map(str, ports.values())), "127.0.0.1"], capture_output=True, text=True).stdout
                return out.count(" open ") == len(ports)
            until(up)
            # One scan each, side by side: a server that lets a probe hang is a giveaway too.
            began = time.monotonic()
            scans = {name: subprocess.Popen(["nmap", "-Pn", "-sT", "-sV", "-p", str(port), "127.0.0.1"], stdout=subprocess.PIPE, text=True) for name, port in ports.items()}
            seen, took = {}, {}
            while len(seen) < len(scans) and time.monotonic() - began < PATIENCE:
                for name, p in scans.items():
                    if name not in seen and p.poll() is not None:
                        seen[name] = next((line for line in p.stdout.read().splitlines() if re.match(r"\d+/tcp", line)), "")
                        took[name] = round(time.monotonic() - began)
                time.sleep(0.2)
            for name, p in scans.items():
                if name not in seen:
                    p.kill()
                    seen[name] = f"not done after {PATIENCE} s"
            # A decoy that nmap could not name, or named emptily, gets one more scan on its own, off the load of the
            # others: under a busy machine a probe can time out before the agent, slow then, has answered.
            def line(out):
                return next((ln for ln in out.splitlines() if re.match(r"\d+/tcp", ln)), "")
            for name in [n for n in ports if not re.search(NAMED[n], seen[n])]:
                again = subprocess.run(["nmap", "-Pn", "-sT", "-sV", "--version-all", "-p", str(ports[name]), "127.0.0.1"], capture_output=True, text=True, timeout=200)
                seen[name] = "retried: " + line(again.stdout)
        finally:
            agent.terminate()
            agent.wait()
    print(json.dumps({name: f"{took.get(name)} s: {line}" for name, line in seen.items()}, indent=1))
    wrong = {name: line for name, line in seen.items() if not re.search(NAMED[name], line)}
    assert not wrong, f"{wrong}\nthe agent said:\n" + (tmp_path / "log").read_text("utf-8", "replace")[-3000:]
