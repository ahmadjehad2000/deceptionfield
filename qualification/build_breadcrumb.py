"""Build the stdlib-only Windows/Linux endpoint artifact from the reviewed source."""
import argparse
import hashlib
from pathlib import Path
import zipfile


def build(source, output):
    content = source.read_text("utf-8-sig").replace("\r\n","\n").encode()
    member = zipfile.ZipInfo("__main__.py", date_time=(1980,1,1,0,0,0))
    member.create_system = 3
    member.external_attr = 0o100644 << 16
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(member, content)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    print(build(root/"deceptionfield/breadcrumb.py",args.output))
