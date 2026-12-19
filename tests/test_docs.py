"""Documentation checks that need no database: links resolve, the license is in place, nothing private leaks."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PRIVATE_PREFIXES = ("docs/internal", "releases", "dist", "qualification", "deployment", ".evidence", "outputs")
PRIVATE_ROOT_FILES = {"OPERATIONS.md", "COMMANDS.md", "QUALIFICATION.md", "MISSION.md", "DESIGN.md"}
TOP_LEVEL = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md")


def doc_files():
    files = [ROOT / n for n in TOP_LEVEL]
    files += sorted((ROOT / "docs").glob("*.md"))
    return files


def test_relative_links_resolve_and_are_public():
    checked = 0
    for path in doc_files():
        for target in LINK.findall(path.read_text("utf-8")):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            resolved = (path.parent / target.split("#", 1)[0]).resolve()
            assert resolved.exists(), f"{path.name} links to missing {target}"
            rel = resolved.relative_to(ROOT).as_posix()
            assert not rel.startswith(PRIVATE_PREFIXES), f"{path.name} links to private path {rel}"
            assert not rel.startswith("SESSION-"), f"{path.name} links to {rel}"
            assert rel not in PRIVATE_ROOT_FILES, f"{path.name} links to non-public {rel}"
            checked += 1
    assert checked > 0


def test_license_is_agpl():
    assert (ROOT / "LICENSE").read_text("utf-8").lstrip().startswith("GNU AFFERO GENERAL PUBLIC LICENSE")


def test_readme_names_installer():
    assert "install.sh" in (ROOT / "README.md").read_text("utf-8")


def test_no_private_names_or_misspellings():
    misspelled = ("decei" + "ption").lower()
    client = ("Medical" + " Circles").lower()
    for path in doc_files():
        text = path.read_text("utf-8")
        low = text.lower()
        assert misspelled not in low, f"{path.name} has the misspelled product name"
        assert client not in low, f"{path.name} names a client"
        assert not EMAIL.search(text), f"{path.name} contains an email address"


def test_readme_does_not_carry_the_former_name():
    assert "rusefield" not in (ROOT / "README.md").read_text("utf-8").lower()


def _pyproject_tag():
    import importlib.util
    import tomllib
    spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    return module.tag_from_pep440(version)


def test_install_urls_are_pinned_to_the_current_tag():
    url = re.compile(r"releases/download/([^/\s]+)/install\.sh")
    tag = _pyproject_tag()
    seen = 0
    for path in doc_files():
        text = path.read_text("utf-8")
        assert "releases/latest/download/install.sh" not in text, f"{path.name} uses the latest URL, which skips pre-releases"
        for found in url.findall(text):
            assert found == tag, f"{path.name} installs {found}, pyproject is {tag}"
            seen += 1
    assert seen >= 2  # One-line install and the read-first alternative; the README installs from a checkout.


def test_public_allowlist_ships_keys_dir():
    lines = (ROOT / "scripts" / "public-allowlist.txt").read_text("utf-8").splitlines()
    assert "keys/" in lines
    assert (ROOT / "keys" / "README.md").is_file()
    assert not (ROOT / "keys" / "release.pub").exists(), "release.pub is added by the maintainers, not committed here"
