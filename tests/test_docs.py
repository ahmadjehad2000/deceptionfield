"""Documentation checks that need no database: links resolve, the license is in place, nothing private leaks."""
from pathlib import Path
import re
import subprocess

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


def test_nothing_published_carries_the_former_name():
    """Every file the public snapshot exports, by name and by content (binary files included)."""
    former = ("ruse" + "field").encode()
    paths = [line.strip() for line in (ROOT / "scripts" / "public-allowlist.txt").read_text("utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    listed = subprocess.run(["git", "ls-files", "-z", "--", *paths], cwd=ROOT, capture_output=True, check=True).stdout
    files = [rel for rel in listed.decode().split("\0") if rel and (ROOT / rel).is_file()]
    assert len(files) > 300 and "README.md" in files and not [rel for rel in files if rel.startswith("docs/internal")]
    hits = [rel for rel in files if former in rel.lower().encode() or former in (ROOT / rel).read_bytes().lower()]
    assert not hits, hits


def _pyproject_tag():
    import importlib.util
    import tomllib
    spec = importlib.util.spec_from_file_location("sign_release", ROOT / "scripts" / "sign_release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    return module.tag_from_pep440(version)


def test_install_urls_are_pinned_to_the_current_tag():
    # The one-line install reads install.sh from the tag (raw.githubusercontent.com/OWNER/REPO/TAG/install.sh);
    # the same file is a release asset (releases/download/TAG/install.sh).
    url = re.compile(r"(?:releases/download|raw\.githubusercontent\.com/[^/\s]+/[^/\s]+)/([^/\s]+)/install\.sh")
    tag = _pyproject_tag()
    seen = 0
    for path in doc_files():
        text = path.read_text("utf-8")
        assert "releases/latest/download/install.sh" not in text, f"{path.name} uses the latest URL, which skips pre-releases"
        for found in url.findall(text):
            assert found == tag, f"{path.name} installs {found}, pyproject is {tag}"
            seen += 1
    assert seen >= 3  # The one-line install and the read-first alternative in docs/install.md, and the README.


def test_public_allowlist_ships_keys_dir():
    lines = (ROOT / "scripts" / "public-allowlist.txt").read_text("utf-8").splitlines()
    assert "keys/" in lines
    assert (ROOT / "keys" / "README.md").is_file()
    assert not (ROOT / "keys" / "release.pub").exists(), "release.pub is added by the maintainers, not committed here"


def _installer_repository():
    return re.search(r"^REPO=(\S+)$", (ROOT / "install.sh").read_text("utf-8"), re.M).group(1)


def test_everything_installs_from_the_one_published_repository():
    """install.sh names the GitHub repository once (REPO). The image defaults, the deployment kit's sensor image,
    the image label, the release workflow and the install documentation must all name that repository."""
    repo = _installer_repository()
    image = f"ghcr.io/{repo}"
    read = lambda name: (ROOT / name).read_text("utf-8")  # noqa: E731
    assert re.findall(r"\$\{DF_IMAGE:-([^}]+)\}", read("deploy/compose.yaml")) == [image]
    assert re.search(r"^DF_IMAGE=(.+)$", read("deploy/.env.example"), re.M).group(1) == image
    assert re.search(r'^IMAGE = "([^":]+):', read("deceptionfield/deploykit.py"), re.M).group(1) == image
    assert f'org.opencontainers.image.source="https://github.com/{repo}"' in read("Dockerfile")
    assert re.search(r"^  IMAGE: (\S+)$", read(".github/workflows/release.yml"), re.M).group(1) == image
    for name in ("README.md", "docs/install.md", "keys/README.md"):
        text = read(name)
        for found in re.findall(r"(?:ghcr\.io|github\.com|raw\.githubusercontent\.com)/([\w.-]+/deceptionfield)\b", text):
            assert found == repo, f"{name} points at {found}, install.sh installs from {repo}"
    assert f"raw.githubusercontent.com/{repo}/" in read("README.md")


def test_documented_signer_is_the_one_the_installer_checks():
    """The cosign identity in docs/install.md is the pattern install.sh verifies against, for its repository."""
    repo = _installer_repository()
    signer = f"^https://github\\.com/{repo}/\\.github/workflows/release\\.yml@refs/tags/v"
    install = (ROOT / "install.sh").read_text("utf-8")
    assert 'SIGNER="^https://github\\\\.com/$REPO/\\\\.github/workflows/release\\\\.yml@refs/tags/v"' in install
    assert (ROOT / "docs" / "install.md").read_text("utf-8").count(f"--certificate-identity-regexp '{signer}'") == 3


def test_the_newest_upgrade_steps_apply_the_migration():
    """`up -d` alone does not: the manager then answers every agent with an error (found upgrading 0.2.7 to 0.2.8)."""
    text = (Path(__file__).parents[1] / "CHANGELOG.md").read_text("utf-8")
    newest = text.split("\n## ")[1]
    steps = newest.split("### Upgrading from", 1)[1]
    assert "manager --config /config/manager.toml migrate`" in steps
