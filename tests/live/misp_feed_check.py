"""Hold the Deceptionfield MISP feed against PyMISP: each event loads as a MISPEvent; manifest.json entries equal
what PyMISP's MISPEvent.manifest (the feed generator's) derives from the event; hashes.csv equals
attributes_hashes('md5') per event, as MISP's feed generator writes it."""
import csv, json, sys
from pathlib import Path
from pymisp import MISPEvent
feed = Path(sys.argv[1])
manifest = json.loads((feed / "manifest.json").read_text())
ours = {}
for row in csv.reader((feed / "hashes.csv").read_text().splitlines()):
    ours.setdefault(row[1], set()).add(row[0])
problems = 0
for uuid, entry in manifest.items():
    event = MISPEvent()
    event.load(json.loads((feed / f"{uuid}.json").read_text()))
    ref = dict(event.manifest[uuid])
    # PyMISP's tag defaults, and its int timestamp where MISP servers' own feeds write a string: equivalent.
    ref["Tag"] = [{k: v for k, v in tag.items() if k not in ("local", "relationship_type")} for tag in ref.get("Tag", [])]
    entry = dict(entry, timestamp=int(entry["timestamp"]))
    for key in sorted(set(ref) | set(entry)):
        if json.dumps(ref.get(key), sort_keys=True, default=str) != json.dumps(entry.get(key), sort_keys=True, default=str):
            problems += 1
            print(f"{uuid} manifest {key}: ours {entry.get(key)!r} pymisp {ref.get(key)!r}")
    want = set(event.attributes_hashes("md5"))
    if want != ours.get(uuid, set()):
        problems += 1
        print(f"{uuid} hashes: ours {sorted(ours.get(uuid, set()))} pymisp {sorted(want)}")
    print(f"{uuid}: {len(event.attributes)} attributes, {len(event.objects)} objects, tags {[t.name for t in event.tags]}")
print("problems:", problems)
