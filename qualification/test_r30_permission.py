import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

FIXTURE = Path(__file__).with_name("continuation") / "R30.json"

def run_record(data, enabled=True):
    env = os.environ.copy()
    env.pop("DECEPTIONFIELD_ENABLE_R30",None)
    if enabled:
        env["DECEPTIONFIELD_ENABLE_R30"]="1"
    return subprocess.run([sys.executable,"-m","deceptionfield.evidence_cli","installer-consent"],
                          input=json.dumps(data),capture_output=True,text=True,env=env)

class InstallerConsent(unittest.TestCase):
    def test_R30_grants_and_admin_choice(self):
        evidence = json.loads(FIXTURE.read_text())
        data = {"tenant":"trial", "inventories":[{"principal":str(c["case"]), "before":c["before"],
                "after":c["after"]} for c in evidence["raw_cases"]]}
        call = run_record(data)
        self.assertEqual(call.returncode,0,call.stderr)
        review = json.loads(call.stdout)
        self.assertEqual(review["residual"],{"2":["installer"],"6":["installer"]})
        self.assertIsNone(review["selection"])
        for choice in ("manual","temporary-consent"):
            data["decision"]={"authority":"trial-admin","record_id":review["record_id"],
                              "path":choice,"accepted":True}
            saved=json.loads(run_record(data).stdout)
            self.assertEqual(saved["selection"],data["decision"])
            self.assertEqual(saved["residual"],review["residual"])
        data["tenant"]="other-tenant"
        self.assertNotEqual(run_record(data).returncode,0)
        data["tenant"]="trial"
        data["inventories"][2]["after"]=["reader"]
        self.assertNotEqual(run_record(data).returncode,0)
        self.assertIn("DECEPTIONFIELD_ENABLE_R30 is disabled",run_record(data,False).stderr)

