"""The console's RMM matrix (RMM_OSES in console/src/pages/onboard/RmmKit.tsx) is tested against this fixture,
which is generated from agentkit.RMMS here, so the two cannot drift apart unnoticed."""
import json
from pathlib import Path

from deceptionfield import agentkit

FIXTURE = Path(__file__).resolve().parent.parent / "console" / "src" / "test" / "rmm-matrix.json"


def matrix_json():
    matrix = {name: {"label": rmm.label, "oses": list(rmm.oses)} for name, rmm in agentkit.RMMS.items()}
    return json.dumps(matrix, indent=2) + "\n"


def test_console_rmm_fixture_is_current():
    """A stale or missing fixture is rewritten and the test fails: commit the new file, then fix the console."""
    expected = matrix_json()
    current = FIXTURE.read_text("utf-8") if FIXTURE.exists() else None
    if current != expected:
        FIXTURE.write_text(expected, "utf-8", newline="\n")
        raise AssertionError(f"{FIXTURE} was stale and has been regenerated from agentkit.RMMS; commit it")
