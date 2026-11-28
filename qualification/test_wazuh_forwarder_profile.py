"""Exercise the Wazuh receiver profile through its staging and checking commands."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "deployment/integrations/wazuh-2.0.2/agent_profile.py"
SAMPLE = """<!-- site policy -->
<ossec_config>
  <client><server><address>manager.example.test</address></server></client>
  <client_buffer><disabled>no</disabled><queue_size>5000</queue_size>
    <events_per_second>500</events_per_second></client_buffer>
</ossec_config>
<ossec_config><logging><log_format>plain</log_format></logging></ossec_config>
"""


class ForwarderProfile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name)
        self.staged = self.source / "staged"
        (self.source / "ossec.conf").write_text(SAMPLE)
        (self.source / "local_internal_options.conf").write_text("unrelated.option=7\n")

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)

    def test_default_stage_readback_and_retry(self):
        self.assertNotEqual(self.run_cli("check", self.source).returncode, 0)
        args = ("stage", self.source, self.staged)
        self.assertEqual(self.run_cli(*args).returncode, 0)
        snapshot = {p.name: p.read_bytes() for p in self.staged.iterdir()}
        self.assertEqual(self.run_cli("check", self.staged).returncode, 0)
        self.assertEqual(self.run_cli(*args).returncode, 0)
        self.assertEqual(snapshot, {p.name: p.read_bytes() for p in self.staged.iterdir()})
        self.assertEqual((self.source / "ossec.conf").read_text(), SAMPLE)
        self.assertIn(b"manager.example.test", snapshot["ossec.conf"])
        self.assertIn(b"unrelated.option=7", snapshot["local_internal_options.conf"])
        self.assertIn(b"<!-- site policy -->", snapshot["ossec.conf"])

    def test_check_detects_drift_and_stage_preserves_operator_edits(self):
        self.assertEqual(self.run_cli("stage", self.source, self.staged).returncode, 0)
        conf = self.staged / "local_internal_options.conf"
        conf.write_text("logcollector.queue_size=1024\n")
        self.assertNotEqual(self.run_cli("check", self.staged).returncode, 0)
        self.assertNotEqual(self.run_cli("stage", self.source, self.staged).returncode, 0)
        self.assertEqual(conf.read_text(), "logcollector.queue_size=1024\n")

    def test_conflicting_collector_options(self):
        conf = self.source / "local_internal_options.conf"
        conf.write_text("logcollector.queue_size=1234\nlogcollector.queue_size=5678\n")
        self.assertNotEqual(self.run_cli("stage", self.source, self.staged).returncode, 0)
        self.assertFalse(self.staged.exists())

    def test_conflicting_archive_input(self):
        (self.source / "ossec.conf").write_text(SAMPLE + """
<ossec_config><localfile><location>/var/log/deceptionfield/observations.ndjson</location>
<log_format>syslog</log_format></localfile></ossec_config>""")
        self.assertNotEqual(self.run_cli("stage", self.source, self.staged).returncode, 0)
        self.assertFalse(self.staged.exists())


if __name__ == "__main__":
    unittest.main()
