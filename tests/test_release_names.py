"""A hotfix is released as -hf, and its agents carry -hotfix, which the installed ones can read. The workflow writes the
release's text itself, so nobody publishes an empty one by hand again."""
import importlib.util
import re
from pathlib import Path

import pytest

from deceptionfield import agentupdate, upkeep

ROOT = Path(__file__).resolve().parents[1]


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sign_release, release_notes = script("sign_release"), script("release_notes")
# What an agent of 0.2.5-hotfix to 0.2.6 reads as a version (agent/internal/update/version.go of those releases).
INSTALLED = re.compile(r"v?\d+\.\d+\.\d+(?:-?(?:alpha|a|beta|b|rc)\.?\d+|-hotfix(?:\.\d+)?)?")


@pytest.mark.parametrize("package", ["0.2.5.post1", "0.2.6.post1", "0.2.6.post2", "0.2.6", "0.3.0rc1"])
def test_the_console_the_tag_and_the_agents_mean_one_release(package):
    tag = sign_release.tag_from_pep440(package)
    assert sign_release.pep440_from_tag(tag) == package
    if "rc" not in package:
        assert tag == f"v{upkeep.spelled(package)}"
    agents = sign_release.agent_version(tag.removeprefix("v"))
    assert INSTALLED.fullmatch(agents) and agentupdate.parse(agents) == agentupdate.parse(tag)


def test_the_signed_agents_are_this_releases():
    package = re.search(r'^version = "(.+)"', (ROOT / "pyproject.toml").read_text("utf-8"), re.M)[1]
    here = sign_release.agent_version(sign_release.tag_from_pep440(package).removeprefix("v"))
    signed = (ROOT / "keys" / "agent-VERSION").read_text("utf-8").strip()
    assert agentupdate.parse(signed) <= agentupdate.parse(here)  # Signed after the version is raised, never ahead of it.
    assert not sign_release.check_versions(ROOT, sign_release.tag_from_pep440(package).removeprefix("v"))


CHANGELOG = """# Changelog

## 0.2.6-hf

Two gaps ([docs](docs/agent.md#a), [web](https://example.org/x)).

### Upgrading from 0.2.6

[Its steps](#upgrading-from-025-hotfix).

## 0.2.6

Older.
"""


def test_the_text_of_a_release_is_its_section_with_links_that_work():
    text = release_notes.notes(CHANGELOG.replace("\n", "\r\n"), "v0.2.6-hf")
    base = "https://github.com/ahmadjehad2000/deceptionfield/blob/v0.2.6-hf/"
    assert text.startswith("Two gaps") and "Older" not in text and "### Upgrading from 0.2.6" in text
    assert f"]({base}docs/agent.md#a)" in text and "](https://example.org/x)" in text
    assert f"]({base}CHANGELOG.md#upgrading-from-025-hotfix)" in text


@pytest.mark.parametrize("tag", ["v0.2.7", "v0.2", "v0.2.6-hf.2"])
def test_no_section_no_release(tag):
    with pytest.raises(ValueError, match="no section"):
        release_notes.notes(CHANGELOG, tag)


def test_the_workflow_needs_no_release_made_by_hand():
    flow = (ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
    guard, rest = flow.split("\n  build:\n", 1)
    assert 'release_notes.py "$TAG"' in guard  # Before anything is built.
    assert '--draft --verify-tag --notes-file "$RUNNER_TEMP/notes.md"' in rest and "--generate-notes" not in flow
    assert "AGENT_VERSION=${{ needs.build.outputs.agent_version }}" in rest
