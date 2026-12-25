"""The agent takes only the profile edits and files that a manager of this project makes (agent/internal/crumbs/limits.go,
agent/internal/filedecoy/limits.go). testdata/manager.json holds one of each; the Go tests read it, and this test holds
it to what the manager really sends, so that a new breadcrumb cannot ship without its agent taking it."""
import json
import os
from pathlib import Path

from deceptionfield import breadcrumbs, decoys

FIXTURE = Path(__file__).parent.parent / "agent" / "internal" / "crumbs" / "testdata" / "manager.json"
TARGETS = (("files.corp.example.com", "svc-backup"), ("10.20.30.7", "CORP\\j.doe"), ("a", "a@b.example"),
           ("n" * 60 + ".example.com", "x" * 64))


def made(monkeypatch):
    monkeypatch.setattr(breadcrumbs.secrets, "token_hex", lambda n: "0" * (2 * n))
    edits, files = [], []
    for kind in breadcrumbs.KINDS:
        for target, user in TARGETS:
            for port in (None, 2222):
                for via in breadcrumbs.VIA if kind == "history" else (None,):
                    item = breadcrumbs.item(kind, target, port, None if via == "redis" or kind == "redis" else user, via=via)
                    text = breadcrumbs.text_for("acme", item, "agent-1")
                    if "edit" in item:
                        edits.append({"kind": item["edit"], "content": text})
                    else:
                        files.append({"name": item["filename"], "content": text})
    items = [*decoys.COMMON, *decoys.INDUSTRY.values(), *(decoys.token_file(e, "x", "text") for e in decoys.TOKEN_FILES)]
    files += [{"name": item["filename"], "content": item["text"]} for item in items if item.get("filename")]
    return {"edits": edits, "files": files}


def test_the_agents_limits_are_held_to_what_the_manager_sends(monkeypatch, settings):
    settings.SECRET_KEY = "the key of a test"
    want = made(monkeypatch)
    if os.environ.get("DF_WRITE_FIXTURES"):
        FIXTURE.parent.mkdir(exist_ok=True)
        FIXTURE.write_bytes((json.dumps(want, indent=1) + "\n").encode())
    assert len(want["edits"]) == len(TARGETS) * 2 * 8 and len(want["files"]) > 40
    assert json.loads(FIXTURE.read_text("utf-8")) == want, \
        "The manager sends something new: teach the agent's limits.go, then run this test with DF_WRITE_FIXTURES=1"
