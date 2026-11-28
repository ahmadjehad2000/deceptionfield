"""Offline rule contract and optional real Wazuh decoder corpus for a disposable manager."""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
import unittest
import xml.etree.ElementTree as ET

BASE = Path(__file__).resolve().parent
RULES = {
    "ms-sharepoint-download": ("sharepoint", "download", "downloaded", "100814", "7"),
    "ms-blob-read": ("blob", "read", "read", "100815", "7"),
    "ms-entra-attempt": ("entra", "sign-in", "failed", "100816", "9"),
    "ms-entra-success": ("entra", "sign-in", "success", "100817", "13"),
}
LOCATION = "(df202-synthetic) any->/var/log/deceptionfield/observations.ndjson"


def corpus():
    for rule, (kind, action, outcome, number, level) in RULES.items():
        event = {"event_id": "be1ceef1-2082-49f2-a718-61eee2f670f5", "site": "sandbox", "sensor": "ms-sandbox",
                 "listener": kind, "action": action, "outcome": outcome, "soc_context": {"finding_rule": rule,
                 "finding_ref": "RF-17", "placement_audience": "restricted", "exercise_status": "unknown"}}
        yield rule, event, rule
        for field, value in (("soc_context.finding_rule", "unknown"), ("soc_context.finding_ref", None),
                             ("soc_context.placement_audience", "public"), ("soc_context.exercise_status", "confirmed"),
                             ("action", "preview"), ("outcome", "name-only"), ("listener", "web")):
            altered = copy.deepcopy(event)
            obj = altered["soc_context"] if field.startswith("soc_context.") else altered
            obj[field.split(".")[-1]] = value
            yield rule + "/" + field, altered, None


def elastic_matches(query, event):
    # This pack deliberately uses only AND, exact keyword terms and an existence check.
    for term in query.split(" AND "):
        key, value = term.split(":", 1)
        actual = event
        for field in key.split("."):
            actual = actual.get(field)
        if (value == "*" and not actual) or (value != "*" and actual != json.loads(value)):
            return False
    return True


class RulesTest(unittest.TestCase):
    def test_projection_contract(self):
        children = ET.parse(BASE / "microsoft_rules.xml").findall("rule")
        rules = {rule.get("id"): rule for rule in children}
        self.assertEqual(len(children), 4)
        self.assertEqual(set(rules), {v[3] for v in RULES.values()})
        native = {rule: json.loads((BASE / (rule + ".json")).read_text()) for rule in RULES}
        self.assertEqual(len({obj["rule_id"] for obj in native.values()}), 4)
        mappings = tomllib.loads((BASE / "reader-mapping.toml").read_text())["wazuh_readers"]["site-reader"]["finding_rule_ids"]
        for rule, (kind, action, outcome, rid, level) in RULES.items():
            self.assertEqual(mappings[rule], rid)
            self.assertEqual(rules[rid].findtext("if_sid"), "100810")
            self.assertEqual(rules[rid].get("level"), level)
            self.assertEqual(native[rule]["actions"], [])
        for name, event, expected in corpus():
            with self.subTest(case=name):
                elastic = [k for k, obj in native.items() if elastic_matches(obj["query"], event)]
                matches = []
                for key, (_, _, _, rid, _) in RULES.items():
                    xml = rules[rid]
                    fields = {n.get("name"): n.text for n in xml.findall("field")}
                    fields["action"] = xml.findtext("action")
                    values = {**event, **{"soc_context." + k: v for k, v in event["soc_context"].items()}}
                    if all(re.fullmatch(pattern, values.get(field) or "") for field, pattern in fields.items()):
                        matches.append(key)
                wanted = [expected] if expected else []
                self.assertEqual(matches, wanted)
                self.assertEqual(elastic, wanted)

    @unittest.skipUnless(os.environ.get("DF_MS_WAZUH_CONTAINER"), "optional disposable Wazuh manager")
    def test_real_wazuh_logtest(self):
        container = os.environ["DF_MS_WAZUH_CONTAINER"]
        self.assertRegex(container, r"^df-ms-rules-[0-9a-f]+$")
        # One real positive per rule plus each benign variant once.
        checks = [(name, event, key) for name, event, key in corpus()
                  if key or name.startswith("ms-sharepoint-download/")]
        for name, event, key in checks:
            expected = ":".join(RULES[key][-2:]) + ":json" if key else "100810:3:json"
            result = subprocess.run(["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest",
                                     "-q", "-l", LOCATION, "-U", expected],
                                    input=json.dumps(event) + "\n", capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, name + " " + result.stderr[-300:])


if __name__ == "__main__":
    unittest.main(verbosity=2)
