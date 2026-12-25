"""One version, one build (the MSSP ledger's #28): what the release workflow refuses, and that it publishes last."""
import importlib.util
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_guard", ROOT / "scripts" / "release_guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

CI = ".github/workflows/ci.yml"
GREEN = {"path": CI, "status": "completed", "conclusion": "success"}


def run(**more):
    return {**GREEN, **more}


@pytest.mark.parametrize("releases, runs, on_main, says", [
    ([], [GREEN], True, []),
    ([{"tag_name": "v0.2.5", "draft": True}], [GREEN], True, []),  # Left by a run that failed.
    ([{"tag_name": "v0.2.4", "draft": False}], [GREEN], True, []),
    ([{"tag_name": "v0.2.5", "draft": False}], [GREEN], True, ["published already"]),
    ([], [], True, ["has not run"]),
    ([], [run(status="in_progress", conclusion=None)], True, ["still running"]),
    ([], [run(conclusion="failure")], True, ["did not pass"]),
    ([], [run(conclusion="cancelled"), GREEN], True, []),  # main's run lost a machine, the tag's passed.
    ([], [run(path=".github/workflows/release.yml")], True, ["has not run"]),  # Another workflow's success.
    ([], [GREEN], False, ["not on main"]),
    ([{"tag_name": "v0.2.5"}], [], False, ["published already", "has not run", "not on main"]),
])
def test_what_is_refused(releases, runs, on_main, says):
    found = guard.refusals("v0.2.5", releases, runs, on_main)
    assert len(found) == len(says) and all(part in line for part, line in zip(says, found, strict=True))


def test_nothing_is_built_before_the_guard_and_the_files_come_before_publishing():
    text = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    flow = yaml.safe_load(text)
    assert set(flow[True]) == {"workflow_dispatch"}  # YAML reads `on` as true.
    jobs = flow["jobs"]
    assert jobs["build"]["needs"] == "guard" and all("needs" in job for name, job in jobs.items() if name != "guard")
    order = [text.index(part) for part in ("--draft --verify-tag", "gh release upload", "--draft=false --latest", ':latest" "${IMAGE}@')]
    assert order == sorted(order) and text.count("gh release upload") == 1
