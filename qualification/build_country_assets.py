"""Build offline dashboard assets from DB-IP Lite CSV.gz and Natural Earth GeoJSON."""
import csv
import gzip
import json
import sys
from ipaddress import ip_address
from pathlib import Path

out = Path(__file__).resolve().parents[1] / "deceptionfield" / "data"
out.mkdir(exist_ok=True)
with gzip.open(sys.argv[1], "rt", encoding="ascii") as source:
    for version, width in ((4, 4), (6, 16)):
        source.seek(0)
        previous = -1
        with (out / f"country-v{version}.bin").open("wb") as target:
            for first, last, code in csv.reader(source):
                if (":" in first) != (version == 6):
                    continue
                start, end = int(ip_address(first)), int(ip_address(last))
                if start <= previous or end < start:
                    raise ValueError("Overlapping or reversed country range")
                if start > previous + 1:
                    target.write((start - 1).to_bytes(width) + b"ZZ")
                target.write(end.to_bytes(width) + code.encode("ascii"))
                previous = end

world = json.loads(Path(sys.argv[2]).read_text("utf-8"))
paths = []
for feature in world["features"]:
    prop, geometry = feature["properties"], feature["geometry"]
    code = prop.get("ISO_A2_EH", prop["ISO_A2"])
    polygons = geometry["coordinates"]
    if geometry["type"] == "Polygon":
        polygons = [polygons]
    path = "".join("M" + " ".join(f"{lon+180:.1f},{85-lat:.1f}" for lon,lat in ring) + "Z"
                   for polygon in polygons for ring in polygon)
    paths.append([code, prop["NAME_EN"], path])
(out / "world.json").write_text(json.dumps(paths, separators=(",", ":")), encoding="utf-8")
