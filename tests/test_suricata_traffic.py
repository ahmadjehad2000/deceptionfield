"""Suricata with the rules /feeds/suricata.rules writes, over traffic real attack tools sent to the decoys (VER-012).

tests/fixtures/suricata/<attack>.pcap is one attack each, captured on the loopback interface while redis-cli, the
docker CLI, curl, psql, the MySQL client and adb attacked the agent's decoys (agent/internal/listener/
attacktools_test.go, DF_ATTACK_TOOLS=1, every decoy naming the attack). Each content rule must fire on its own
capture, and no rule may fire on a capture of another protocol. Needs the suricata binary.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from deceptionfield import feeds

PCAPS = Path(__file__).parent / "fixtures" / "suricata"
BASE = 1910000
SID = {name: BASE + 1000 + n for n, name in enumerate(feeds.EXPLOIT_RULES)}
# A capture may also carry another attack's pattern: the docker CLI's privileged create is a container create.
ALSO = {"docker-host-escape": {"docker-container-create"}}
FAMILY = {name: name.split("-")[0] for name in SID}

# CI installs Suricata and sets DF_REQUIRE_SURICATA, so the test cannot pass there by skipping.
pytestmark = pytest.mark.skipif(shutil.which("suricata") is None and not os.environ.get("DF_REQUIRE_SURICATA"),
                                reason="suricata is not installed")


def alerts(pcap: Path, tmp_path: Path) -> set[int]:
    rules = tmp_path / "deceptionfield.rules"
    rules.write_text("\n".join(feeds.content_rule(name, BASE, 1) for name in SID) + "\n", "utf-8")
    logs = tmp_path / pcap.stem
    logs.mkdir()
    subprocess.run(["suricata", "-r", str(pcap), "-S", str(rules), "-l", str(logs), "-k", "none",
                    "--set", "vars.address-groups.HOME_NET=[127.0.0.1/32]",
                    "--set", "vars.address-groups.EXTERNAL_NET=any"],
                   check=True, capture_output=True, timeout=120)
    sids = set()
    for line in (logs / "eve.json").read_text("utf-8").splitlines():
        event = json.loads(line)
        if event.get("event_type") == "alert":
            sids.add(event["alert"]["signature_id"])
    return sids


def test_every_rule_has_a_capture():
    assert {p.stem for p in PCAPS.glob("*.pcap")} == set(SID)


@pytest.mark.parametrize("attack", sorted(SID))
def test_the_rule_fires_on_its_attack_and_nothing_else_does(attack, tmp_path):
    fired = alerts(PCAPS / f"{attack}.pcap", tmp_path)
    assert SID[attack] in fired, fired
    expected = {SID[attack]} | {SID[name] for name in ALSO.get(attack, ())}
    # Within one protocol several rules may match one request (each names a different abuse); across protocols, none.
    strays = {name for name, sid in SID.items() if sid in fired - expected and FAMILY[name] != FAMILY[attack]}
    assert not strays, strays
