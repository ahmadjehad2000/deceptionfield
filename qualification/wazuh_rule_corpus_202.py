"""Check the downstream pack on a disposable Wazuh manager with its real decoder."""
import argparse
import json
from pathlib import Path
import subprocess


LOCATION = "(df202-unit) any->/var/log/deceptionfield/observations.ndjson"
RECORD = {"event_id": "a99a0141-6eb2-4552-b93b-1c817c9a6b71", "site": "qa-warehouse",
          "sensor": "qa-sensor", "action": "GET", "outcome": "served",
          "soc_context": {"placement_audience": "restricted", "finding_ref": "RF-7"}}


def run(container):
    if not container.startswith("df202") or not container.endswith("-wazuh.manager-1"):
        raise ValueError("The target must be a disposable df202 Wazuh Compose manager")
    checks = [
        ("retrieval", {}, "100811:7:json"),
        ("synthetic-use", {"action": "credential", "outcome": "synthetic use"}, "100812:9:json"),
        ("smb-read", {"action": "synthetic_file", "outcome": "read"}, "100813:8:json"),
        ("preview", {"action": "HEAD", "outcome": "headers sent"}, "100810:3:json"),
        ("wrong-action", {"action": "HEAD"}, "100810:3:json"),
        ("ordinary-challenge", {"action": "credential", "outcome": "challenge"}, "100810:3:json"),
        ("directory-open", {"action": "directory", "outcome": "opened"}, "100810:3:json"),
        ("missing-context", {"soc_context": {}}, "100810:3:json"),
        ("public", {"soc_context": {"placement_audience": "public", "finding_ref": "RF-7"}}, "100810:3:json"),
        ("suppressed-preview", {"soc_context": {"placement_audience": "restricted",
                                                "finding_ref": None}}, "100810:3:json"),
        ("long-field", {"untrusted_comment": "Z" * 1024}, "100811:7:json"),
    ]
    results = {}
    command = ["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest"]
    for name, additional, expected in checks:
        result = subprocess.run([*command, "-q", "-l", LOCATION, "-U", expected],
                                input=json.dumps(RECORD | additional) + "\n", text=True,
                                capture_output=True, timeout=20)
        results[name] = {"expected": expected, "pass": result.returncode == 0}
    for name, location, line in [
        ("malformed-input", LOCATION, "{broken"),
        ("bad-event-id", LOCATION, json.dumps(RECORD | {"event_id": "invalid"})),
        ("wrong-path", "(df202-unit) any->/tmp/observations.ndjson", json.dumps(RECORD)),
    ]:
        result = subprocess.run([*command, "-l", location], input=line + "\n", text=True,
                                capture_output=True, timeout=20)
        # Non-qualifying inputs may match generic system rules. Only these four
        # application rule IDs are disallowed.
        text = result.stdout + result.stderr
        results[name] = {"expected": "no application rule", "pass": result.returncode == 0 and
                         "Phase 1" in text and
                         all("id: '" + str(rule) + "'" not in text for rule in range(100810, 100814))}
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("container")
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    result = run(args.container)
    args.result.write_text(json.dumps(result, indent=2) + "\n")
    raise SystemExit(0 if all(r["pass"] for r in result.values()) else 1)
