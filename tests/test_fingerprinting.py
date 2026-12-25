"""Fingerprint resistance outside the agent (docs/fingerprinting.md): the tarpit contract, what goes to whom, and
the deploy files: Cowrie gets an identity of its own per install, and no deploy file holds a known tell."""
import json
import os
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from deceptionfield import services, wire
from deceptionfield.contracts import Listener

ROOT = Path(__file__).resolve().parent.parent
TELLS = json.loads((ROOT / "tests" / "fingerprint" / "tells.json").read_text("utf-8"))


def manifest(*listeners):
    return services.validate_manifest({"schema_version": 1, "site": "north", "sensor": "build", "assets": {},
                                       "placements": [], "listeners": list(listeners)})


def test_only_a_tcp_or_http_listener_is_a_tarpit_and_false_is_never_stored():
    assert Listener(id="ssh", protocol="tcp", port=22, tarpit=True).tarpit
    assert Listener(id="web", protocol="http", port=80, tarpit=True).tarpit
    with pytest.raises(ValidationError, match="tcp, http or https"):
        Listener(id="smb", protocol="smb", port=445, tarpit=True)
    stored = manifest({"id": "ssh", "protocol": "tcp", "port": 22, "tarpit": True}, {"id": "web", "protocol": "http",
                                                                                     "port": 80})
    assert stored["listeners"][0]["tarpit"] is True and "tarpit" not in stored["listeners"][1]


def test_a_tarpit_goes_only_to_an_agent_that_holds_one():
    stored = manifest({"id": "ssh", "protocol": "tcp", "port": 2222, "tarpit": True})
    assert wire.for_capabilities(stored, {"http", "tcp-banner", "tarpit"}) is stored
    older = wire.for_capabilities(stored, {"http", "tcp-banner"})
    assert older["listeners"] == [{"id": "ssh", "protocol": "tcp", "port": 2222, "banner": ""}]


def test_cowrie_gets_its_own_identity_per_install(tmp_path):
    script = ROOT / "deploy" / "cowrie-persona.sh"
    seen = []
    for n in range(4):
        out = tmp_path / f"cowrie{n}.env"
        subprocess.run(["sh", str(script), str(out)], check=True, timeout=30)
        env = dict(line.split("=", 1) for line in out.read_text().splitlines())
        assert set(env) == {"COWRIE_HONEYPOT_HOSTNAME", "COWRIE_SHELL_KERNEL_VERSION", "COWRIE_SHELL_KERNEL_BUILD_STRING",
                            "COWRIE_SSH_VERSION", "COWRIE_SHELL_SSH_VERSION"}
        build = env["COWRIE_SSH_VERSION"].strip("'").rsplit("+", 1)[1]
        assert env["COWRIE_SHELL_SSH_VERSION"].startswith(f"'OpenSSH_9.2p1 Debian-2+{build}, ")  # ssh -V agrees.
        assert env["COWRIE_SHELL_KERNEL_VERSION"].startswith("6.1.0-") and "Debian" in env["COWRIE_SHELL_KERNEL_BUILD_STRING"]
        seen.append(out.read_text())
        before = out.read_text()
        subprocess.run(["sh", str(script), str(out)], check=True, timeout=30)
        assert out.read_text() == before  # Kept once written.
        assert oct(os.stat(out).st_mode & 0o777) == "0o644"
    assert len(set(seen)) > 1
    compose = (ROOT / "deploy" / "compose.yaml").read_text("utf-8")
    assert 'env_file: [{path: "${DF_HOME}/cowrie.env", required: false}]' in compose
    install = (ROOT / "install.sh").read_text("utf-8")
    assert "cowrie-persona.sh" in install.split("\nFILES=", 1)[1].split("\n", 1)[0]
    assert 'sh "$DF_HOME/cowrie-persona.sh" "$DF_HOME/cowrie.env"' in install


def test_no_deploy_file_holds_a_known_tell():
    tells = TELLS["honeypots"] + TELLS["former"]
    assert all(tell["source"] for tell in tells)
    for path in (ROOT / "deploy").rglob("*"):
        if not path.is_file() or path.name == "compose.yaml":  # compose names the cowrie service and image.
            continue
        text = path.read_text("utf-8", errors="replace")
        for tell in tells:
            if tell.get("case_insensitive"):
                continue  # Product names appear in file names, comments and paths.
            assert tell["text"] not in text, f"{path.name} holds {tell['text']!r}: {tell['source']}"
