#!/usr/bin/env bash
# Scan the actual result of the image_profile_202.sh installation.
set -euo pipefail
umask 077
receipt=$(realpath -e "${1:?supply profile.json from the live Compose check}")
cache=$(realpath -e "${2:?supply a populated Trivy cache with current vulnerability data}")
out=$(realpath -e "${3:?supply an empty output directory}")
test -z "$(ls -A "$out")"
scanner=aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
work=$(mktemp -d)
finish() { rm -f -- "$work/image.tar" "$work/raw.json"; rmdir "$work"; }
trap finish EXIT
test -f "$cache/db/trivy.db"
for role in manager postgres nginx; do
    case "$role" in
        manager) ref=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["manager_image"])' "$receipt");;
        postgres) ref=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["database_image"])' "$receipt");;
        nginx) ref=nginx@sha256:e9eaa7298465eab06d618c51556fdcf3fb5061f9ff40bd28ee898fbd7ee7f900;;
    esac
    docker save "$ref" --output "$work/image.tar"
    scan=(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --memory 1g --cpus 1
          --user "$(id -u):$(id -g)" -v "$cache:/cache" -v "$work/image.tar:/scan/image.tar:ro" "$scanner"
          image --skip-db-update --cache-dir /cache --input /scan/image.tar --no-progress)
    "${scan[@]}" --format json --scanners vuln,secret > "$work/raw.json"
    "${scan[@]}" --format cyclonedx > "$out/$role.cdx.json"
    python3 - "$work/raw.json" "$work/image.tar" "$role" "$ref" "$out" <<'PY'
from collections import Counter
import hashlib,json,pathlib,sys,tarfile
source,archive,role,ref,destination=sys.argv[1:]
j=json.loads(pathlib.Path(source).read_bytes())
with tarfile.open(archive) as tar:
    name=json.load(tar.extractfile("manifest.json"))[0]["Config"]
    config="sha256:"+hashlib.sha256(tar.extractfile(name).read()).hexdigest()
assert config==j["Metadata"]["ImageID"]
hits=[(r.get("Target"),h) for r in j["Results"] for h in r.get("Vulnerabilities",[])]
secrets=[dict(target=r.get("Target"),rule=h["RuleID"]) for r in j["Results"] for h in r.get("Secrets",[])]
summary=dict(image=ref,config_digest=config,platform=j["Metadata"].get("OS"),scanned_at=j["CreatedAt"],
             severities=dict(Counter(h["Severity"] for _,h in hits)),secret_findings=secrets,
             reported_high_critical=[dict(target=t,package=h.get("PkgName"),id=h["VulnerabilityID"],
             severity=h["Severity"],installed=h.get("InstalledVersion"),fixed=h.get("FixedVersion"))
             for t,h in hits if h["Severity"] in ("CRITICAL","HIGH")])
pathlib.Path(destination,f"{role}.json").write_text(json.dumps(summary,indent=2)+"\n")
PY
done
python3 - "$scanner" "$cache/db" "$receipt" "$out" <<'PY'
from datetime import datetime, timezone
import hashlib,json,pathlib,sys
scanner,database,receipt,out=sys.argv[1:]
db=pathlib.Path(database)
output=pathlib.Path(out)
meta=json.loads((db/"metadata.json").read_bytes())
updated=datetime.fromisoformat(meta["UpdatedAt"].replace("Z","+00:00"))
age=(datetime.now(timezone.utc)-updated).total_seconds()
assert 0 <= age <= 86400, "Refresh the Trivy vulnerability database before qualification"
with (db/"trivy.db").open("rb") as f: dbhash=hashlib.file_digest(f,"sha256").hexdigest()
profiles={name:json.loads((output/f"{name}.json").read_text()) for name in ("postgres","manager","nginx")}
okay=all(not r["reported_high_critical"] and not r["secret_findings"] for r in profiles.values())
metadata=dict(scanner=scanner,database_sha256=dbhash,database_updated=meta["UpdatedAt"],database_age_seconds=int(age),
              profile_receipt_sha256=hashlib.sha256(pathlib.Path(receipt).read_bytes()).hexdigest(),
              scanner_severity_gate="PASS" if okay else "FAIL",images={k:v["config_digest"] for k,v in profiles.items()})
(output/"scan.json").write_text(json.dumps(metadata,indent=2)+"\n")
if not okay: raise SystemExit("Image scanner findings require release review")
PY
