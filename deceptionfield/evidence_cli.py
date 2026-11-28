"""Local qualification commands. The caller supplies a JSON record on stdin."""

import argparse
import json
import os
import subprocess
import sys
from .consumer_evidence import audience_receipt, verify_history
from .repository_evidence import reconcile, branch_residue
from . import (
    agent_evidence,
    audit_evidence,
    control_evidence,
    diagnostic_store,
    identity_evidence,
    placement_evidence,
)

COMMANDS = {
    "provider-event": ("R09", placement_evidence.provider_event),
    "origin-review": ("R10", placement_evidence.origin_review),
    "repository-coverage": ("R19", reconcile),
    "branch-residue": ("R20", branch_residue),
    "endpoint-convergence": ("R22", placement_evidence.convergence),
    "reserve-address": ("R23", placement_evidence.reserve_address),
    "binding-impact": ("R24", placement_evidence.binding_impact),
    "machine-signins": ("R27", identity_evidence.machine_totals),
    "directory-change": ("R29", identity_evidence.directory_change),
    "installer-consent": ("R30", identity_evidence.installer_consent),
    "audit-scope": ("R32", identity_evidence.audit_scope),
    "audit-decision": ("R35", audit_evidence.audit_decision),
    "catalog-revision": ("R38", agent_evidence.catalog_revision),
    "tool-outcome": ("R40", agent_evidence.tool_outcome),
    "resource-history": ("R41", agent_evidence.resource_lifetime),
    "minimal-call": ("R42", agent_evidence.minimal_policy),
    "guest-diagnostics": ("R45", diagnostic_store.append_diagnostic),
    "restriction-receipt": ("R47", control_evidence.containment),
    "advisory-admission": ("R48", control_evidence.advisory),
    "consumer-audience": ("R51", audience_receipt),
    "consumer-history": ("R52", verify_history),
    "indicator-review": ("R53", control_evidence.indicator),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=sorted(COMMANDS))
    args = parser.parse_args()
    gap, run = COMMANDS[args.command]
    flag = "DECEPTIONFIELD_ENABLE_" + gap
    if os.environ.get(flag) != "1":
        parser.exit(2, flag + " is disabled\n")
    try:
        data = sys.stdin.buffer.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError("Input exceeds 4 MiB")
        result = run(json.loads(data))
        print(json.dumps(result, allow_nan=False))
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        parser.exit(2, "Invalid or unavailable evidence: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()
