"""Automatic agent updates (docs/agents.md, "Automatic updates").

The sync answer offers an agent the binary this manager bundles for its OS and architecture whenever that binary is
newer than the one reporting. The agent fetches it from /agent/download/ (or the download mirror), checks it against
the SHA-256 from this manager's SHA256SUMS, swaps it in, and puts its previous binary back when the new one does not
sync. It tries that version again a day later, or at once when an admin presses "Update everyone now" (AGAIN).
A few agents get a new version first (rollout.py). Updates are on by default; the `agents.auto_update` setting turns them off for every client, and a client's
own switch pauses them for that client only.
"""
import re

from django.conf import settings

from . import agentdownload, config

_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-?(a|alpha|b|beta|rc)\.?(\d+)|-(hotfix|hf)(?:\.(\d+))?|\.(post)(\d+))?")
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2}
# The capability of an agent that tries a version again it put back. It decides when, by its own clock; `again` in the
# offer changes each time an admin asks. An older agent refuses that version for good, so it is not offered it.
AGAIN = "update-again"
FINAL = 3
# After the release it mends, before the next one. The package spells 0.2.6-hf as 0.2.6.post1; the agents in it carry
# 0.2.6-hotfix, because those installed earlier know no other word and would not take it as later (scripts/sign_release.py).
HOTFIX = 4


def parse(text):
    """A comparable key for an agent version such as 0.2.5, 0.2.5-hotfix, 0.2.6-hf, 0.2.4-rc.1 or 0.2.4rc1; None for dev and other builds."""
    match = _VERSION.fullmatch((text or "").strip())
    if not match:
        return None
    major, minor, patch, pre, number, hotfix, again, post, count = match.groups()
    if hotfix or post:
        return int(major), int(minor), int(patch), HOTFIX, int(again or count or 1)
    return int(major), int(minor), int(patch), _PRE[pre] if pre else FINAL, int(number or 0)


def bundled() -> str | None:
    """The version of the agents built into this manager (AGENT_DIR/VERSION, written by the image build)."""
    try:
        text = (settings.AGENT_DIR / "VERSION").read_text("utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if parse(text) else None


def binary_name(os_name: str, arch: str) -> str:
    return f"deceptionfield-agent-{os_name}-{arch}" + (".exe" if os_name == "windows" else "")


def paused(sensor) -> str | None:
    """Why updates are off for this sensor, or None."""
    if not config.value("agents.auto_update"):
        return "off in Settings"
    if not sensor.site.client.agent_updates:
        return "paused for this client"
    return None


def offer(sensor, report) -> dict | None:
    """The agent_update block for this sync answer, or None: {version, name, url, sha256}."""
    agent = report.agent
    if agent is None:
        return None
    current, target = parse(agent.version), bundled()
    if current is None or target is None or parse(target) <= current or paused(sensor):
        return None
    from . import rollout
    last, tries_again = report.update, AGAIN in agent.capabilities
    if last is not None and last.state != "updated" and last.to_version == target:
        if not tries_again:
            return None  # It was tried here and put back; the agent refuses it too.
    elif not rollout.due(sensor):
        return None  # Its turn comes later.
    name = binary_name(agent.os, agent.arch)
    sums = agentdownload.checksums()
    if not sums or name not in sums:
        return None
    base = config.value("agent_download_base")
    url = f"{base.rstrip('/')}/{name}" if base else f"/agent/download/{name}"
    asked = rollout.asked() if tries_again else ""
    return {"version": target, "name": name, "url": url, "sha256": sums[name], **({"again": asked} if asked else {})}
