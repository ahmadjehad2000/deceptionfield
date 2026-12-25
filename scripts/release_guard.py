"""Whether a version tag may be released: `python3 scripts/release_guard.py TAG COMMIT` in the release workflow.

A version is one build. So a tag is refused once its release is published, before CI has passed on its very commit, and
while that commit is not on `main`. It asks GitHub through `gh` and prints each reason; with none it exits 0. A draft
left by a run that failed half-way does not count: nothing of it was published."""
import json
import os
import subprocess
import sys

CI = ".github/workflows/ci.yml"


def refusals(tag: str, releases: list, runs: list, on_main: bool) -> list[str]:
    """Why `tag` must not be released now; empty when it may. `releases` are GitHub's, `runs` those of the commit."""
    found = []
    if any(row.get("tag_name") == tag and not row.get("draft") for row in releases):
        found.append(f"{tag} is published already. A version is never built twice: raise the number.")
    ci = [run for run in runs if run.get("path", "").partition("@")[0] == CI]
    if not any(run.get("conclusion") == "success" for run in ci):
        state = ("CI has not run on this commit" if not ci else "CI is still running on this commit"
                 if any(run.get("status") != "completed" for run in ci) else "CI did not pass on this commit")
        found.append(f"{state}. Release it once CI is green (repeat the failed jobs if a machine was missing).")
    if not on_main:
        found.append("The tagged commit is not on main. Push it to main first, and tag that commit.")
    return found


def _gh(path: str):
    return json.loads(subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout)


def main(tag: str, commit: str) -> int:
    base = f"repos/{os.environ['GITHUB_REPOSITORY']}"
    compared = _gh(f"{base}/compare/main...{commit}")["status"]  # `behind` or `identical`: main holds the commit.
    reasons = refusals(tag, _gh(f"{base}/releases?per_page=100"),
                       _gh(f"{base}/actions/runs?head_sha={commit}&per_page=100")["workflow_runs"],
                       compared in ("behind", "identical"))
    for reason in reasons:
        print(f"::error::{reason}")
    return 1 if reasons else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
