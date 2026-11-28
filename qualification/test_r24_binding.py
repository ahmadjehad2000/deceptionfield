import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

FIXTURE = Path(__file__).with_name("continuation") / "R24.json"

def command(payload, enabled=True):
    env = os.environ.copy()
    env.pop("DECEPTIONFIELD_ENABLE_R24", None)
    if enabled:
        env["DECEPTIONFIELD_ENABLE_R24"] = "1"
    return subprocess.run([sys.executable, "-m", "deceptionfield.evidence_cli", "binding-impact"],
                          input=json.dumps(payload), text=True, capture_output=True, env=env)

class BindingImpact(unittest.TestCase):
    def test_R24_binding_after_topology_change(self):
        fixture = json.loads(FIXTURE.read_text())
        data = {"assets": {}, "dns": fixture["resolver_answers"], "references": []}
        expected = set()
        for c in fixture["cases"]:
            asset = c["name"]
            data["assets"][asset] = [c["current_owner"]]
            data["references"].append({"id":str(c["ref"]), "asset":asset, "kind":c["kind"],
                "target":asset if c["kind"]=="hostname" else c["prior_ip"]})
            if c["broken"]: expected.add(str(c["ref"]))
        result = command(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(json.loads(result.stdout)["repair"]), expected)
        self.assertEqual(len(expected),15)
        data["dns"]["h0.example.test"] = {"status":"TIMEOUT","addresses":[]}
        data["references"].append({"id":"unknown-owner","asset":"absent","kind":"literal","target":"192.0.2.13"})
        result = json.loads(command(data).stdout)
        self.assertEqual(set(result["unknown"]),{"0","1","2","unknown-owner"})
        disabled = command(data, False)
        self.assertNotEqual(disabled.returncode,0)
        self.assertIn("DECEPTIONFIELD_ENABLE_R24 is disabled",disabled.stderr)

