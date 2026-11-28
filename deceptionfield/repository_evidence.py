"""Compare placement approval with a pinned, local Git tree. Never check out a branch."""

import hashlib
import re
import subprocess
from pathlib import Path


def git(repo, *args, check=True):
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        capture_output=True,
        check=check,
        timeout=10,
    )


def tip(repo, branch):
    if not isinstance(branch, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._/-]{0,200}", branch
    ):
        raise ValueError("Invalid branch")
    ref = "refs/heads/" + branch
    git(repo, "check-ref-format", ref)
    result = git(repo, "show-ref", "--verify", "--hash", ref, check=False)
    return result.stdout.decode().strip() if result.returncode == 0 else None


def visible(repo, commit, item):
    path = item["path"]
    if (
        not path
        or len(path) > 512
        or path.startswith("/")
        or "\\" in path
        or any(x in ("", ".", "..") for x in path.split("/"))
    ):
        raise ValueError("Expected a relative Git path")
    if not re.fullmatch("[0-9a-f]{64}", item["sha256"]):
        raise ValueError("Invalid content digest")
    if not commit:
        return False
    obj = commit + ":" + path
    kind = git(repo, "cat-file", "-t", obj, check=False)
    if kind.returncode or kind.stdout.strip() != b"blob":
        return False
    if int(git(repo, "cat-file", "-s", obj).stdout) > 1024 * 1024:
        raise ValueError("Reference exceeds 1 MiB")
    return (
        hashlib.sha256(git(repo, "cat-file", "blob", obj).stdout).hexdigest()
        == item["sha256"]
    )


def reconcile(request):
    repo = Path(request["repository"]).resolve(strict=True)
    commit = tip(repo, request["default_branch"])
    if not commit:
        raise ValueError("Default branch unavailable")
    result = []
    for item in request["proposals"]:
        merged = item["state"] == "merged"
        if merged:
            oid = item["merge_commit"]
            if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid):
                raise ValueError("Expected full merge object ID")
            merged = (
                git(
                    repo, "merge-base", "--is-ancestor", oid, commit, check=False
                ).returncode
                == 0
            )
        result.append(
            {"path": item["path"], "deployed": merged and visible(repo, commit, item)}
        )
    return {"observed_commit": commit, "results": result}


def branch_residue(request):
    repo = Path(request["repository"]).resolve(strict=True)
    results = []
    for proposal in request["proposals"]:
        if proposal["state"] not in ("closed", "rejected"):
            raise ValueError("Expected closed proposal")
        branch = proposal["branch"]
        commit = tip(repo, branch)
        status = "unverified"
        if commit:
            if visible(repo, commit, proposal):
                status = (
                    "retained"
                    if proposal.get("disposition") == "retain"
                    and proposal.get("decision_owner") == proposal["owner"]
                    and proposal.get("decision_commit") == commit
                    else "owner-action"
                )
            else:
                status = "absent-at-snapshot"
        results.append(
            {
                "branch": branch,
                "path": proposal["path"],
                "owner": proposal["owner"],
                "observed_commit": commit,
                "status": status,
            }
        )
    return {"results": results}
