"""Build the standalone Wazuh receiver ZIP from version-controlled inputs."""
import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "deployment/integrations/wazuh-2.0.2"
NAME = "deceptionfield-wazuh-2.0.2-r1"


def build(destination):
    files = {"LICENSE": ROOT / "LICENSE", "NOTICE": ROOT / "NOTICE",
             "SHA256SUMS": PACK / "SHA256SUMS"}
    for line in files["SHA256SUMS"].read_text(encoding="ascii").splitlines():
        checksum, name = line.split("  ", 1)
        if name in files or Path(name).name != name:
            raise ValueError("invalid pack manifest entry")
        path = PACK / name
        if sha256(path.read_bytes()).hexdigest() != checksum:
            raise ValueError("checksum mismatch for " + name)
        files[name] = path

    with ZipFile(destination, "x", compression=ZIP_DEFLATED) as bundle:
        for name, path in sorted(files.items()):
            entry = ZipInfo(NAME + "/" + name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            bundle.writestr(entry, path.read_bytes(), compress_type=ZIP_DEFLATED)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    build(parser.parse_args().destination)
