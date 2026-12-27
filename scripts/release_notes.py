"""The text of a release: `python3 scripts/release_notes.py v0.2.6-hf` prints the changelog's section of that version.

The release workflow writes it, so nobody has to make a release by hand first. Links to files of this repository are made
to point at the tag, because on the Releases page a relative link leads nowhere. No section, no release."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/ahmadjehad2000/deceptionfield/blob"


def notes(changelog: str, tag: str) -> str:
    """The section `## VERSION` of `changelog`, without its heading. ValueError when there is none, or nothing in it."""
    text = changelog.replace("\r\n", "\n")
    found = re.search(rf"^## {re.escape(tag.removeprefix('v'))}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    body = found[1].strip() if found else ""
    if not body:
        raise ValueError(f"CHANGELOG.md has no section for {tag.removeprefix('v')}")

    def link(match):
        to = match[1]
        if re.match(r"[a-z]+:", to):
            return match[0]
        return f"]({REPOSITORY}/{tag}/{'CHANGELOG.md' if to.startswith('#') else ''}{to})"
    return re.sub(r"\]\(([^)\s]+)\)", link, body) + "\n"


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        print(notes((ROOT / "CHANGELOG.md").read_text("utf-8"), sys.argv[1]), end="")
    except (IndexError, ValueError) as error:
        sys.exit(f"::error::{error}")
