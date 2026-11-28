"""Run matched ordinary-client tasks or score completed, independently blinded reviews."""
import argparse
import csv
from datetime import timedelta
import json
from pathlib import Path
import secrets
from statistics import median
import time

import httpx
import yaml


def wait(read):
    for _ in range(100):
        value = read()
        if value:
            return value
        time.sleep(.15)
    raise TimeoutError("Placement qualification did not converge")


TASKS = [
    ("listed", "GET", "public", "served", "", "expected", "A public index lists this reference."),
    ("restricted", "GET", "restricted", "served", "restricted-retrieval", "investigate", "The owner has no scheduled access."),
    ("preview", "GET", "restricted", "served", "", "expected", "A preview job is scheduled for this placement."),
    ("scanner", "GET", "restricted", "served", "", "expected", "A scheduled inventory check covers this placement."),
    ("expired", "GET", "restricted", "expired", "expired-reference", "follow-up", "The owner retired this reference."),
    ("headers", "HEAD", "restricted", "headers sent", "", "insufficient", "Determine what was actually retrieved."),
    ("missing", "GET", "public", "missing", "", "insufficient", "A client requested an unassigned route."),
    ("inactive", "GET", "restricted", "inactive", "", "insufficient", "The owner scheduled the placement for tomorrow."),
    ("copied", "GET", "restricted", "served", "restricted-retrieval", "investigate", "The owner reports that this link may have been copied."),
    ("public-head", "HEAD", "public", "headers sent", "", "expected", "The public index checked the response headers."),
    ("expired-exception", "GET", "restricted", "served", "restricted-retrieval", "investigate", "A maintenance exception ended yesterday."),
    ("provider-down", "GET", "restricted", "served", "restricted-retrieval", "investigate", "The configured peer-list provider is unavailable."),
]


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def run(folder, port):
    import django
    django.setup()
    from django.conf import settings
    from django.utils import timezone
    from deceptionfield.models import Observation, Sensor
    from deceptionfield.services import change, parse_manifest
    if not settings.DATABASES["default"]["NAME"].startswith("rf11_"):
        raise ValueError("Use a disposable rf11_ qualification database")
    folder.mkdir(parents=True, exist_ok=False)
    cases, key = [], []
    sensor = Sensor.objects.get(pk="build", site_id="north")
    stamp = timezone.now()
    for persona, title in (("inventory", "Workshop inventory"), ("handover", "Shift handover notes")):
        manifest = {"schema_version": 1, "site":"north","sensor":"build","assets":{"sheet":title},
                    "listeners":[{"id":"archive","port":port,"protocol":"http","peer_topology":"direct"}],
                    "placements":[],"exceptions":[]}
        for name, _, audience, _, _, _, _ in TASKS:
            if name == "missing":
                continue
            p = {"id":name,"path":"/"+name,"listener":"archive","asset":"sheet","title":title,"owner":"Site owner","audience":audience}
            if name == "expired":
                p["expires"] = (stamp-timedelta(days=1)).isoformat()
            if name == "inactive":
                p["valid_from"] = (stamp+timedelta(days=1)).isoformat()
            manifest["placements"].append(p)
            if name in ("preview","scanner","expired-exception"):
                manifest["exceptions"].append(dict(placement=name,peer="127.0.0.1",owner="Site owner",
                    reason="known preview" if name=="preview" else "scheduled scanner",
                    start=(stamp-timedelta(days=2)).isoformat(),
                    expires=(stamp+timedelta(days=-1 if name=="expired-exception" else 1)).isoformat()))
        sensor = change(sensor.pk,"apply","qualification",parse_manifest(yaml.safe_dump(manifest)))
        rev = sensor.desired_id
        wait(lambda: Sensor.objects.get(pk="build").report.get("listeners",{}).get("archive",{}).get("actual")==rev)
        for name, method, audience, outcome, rule, decision, context in TASKS:
            response = httpx.request(method,f"http://127.0.0.1:{port}/{name}",trust_env=False)
            obs = wait(lambda: Observation.objects.filter(sensor=sensor,revision_id=rev,placement="" if name=="missing" else name).first())
            actual_rule = obs.finding.rule if hasattr(obs,"finding") else ""
            assert (obs.action,obs.outcome,actual_rule) == (method,outcome,rule), name
            assert response.status_code == (410 if outcome=="expired" else 404 if outcome in ("missing","inactive") else 200)
            if outcome == "served":
                assert response.text == title
            if method == "HEAD":
                assert not response.content
            if name=="provider-down":
                assert obs.enrichment=="unavailable"
            label = secrets.token_hex(5)
            cases.append(dict(case=label,context=context,object_description=title,method=method,outcome=obs.outcome,status=response.status_code,
                              audience=obs.audience or "unassigned",exception=obs.exception or "none",
                              rule=actual_rule or "none",enrichment=obs.enrichment,peer_topology=obs.peer_topology))
            key.append(dict(case=label,persona=persona,task=name,expected=decision,event_id=str(obs.event_id)))
    secrets.SystemRandom().shuffle(cases)
    (folder/"cases.json").write_text(json.dumps(cases,indent=2))
    write_csv(folder/"review.csv",[dict(case=c["case"],decision="",seconds="",changed_decision="") for c in cases])
    write_csv(folder/"coordinator-key.csv",key)
    print(f"{len(cases)} ordinary-client cases reconciled, {len(set(r['persona'] for r in key))} personas")


def score(keyfile, reviewfiles):
    key = {r["case"]:r for r in read_csv(keyfile)}
    decisions = {"expected","investigate","follow-up","insufficient"}
    assignments = []
    for path in reviewfiles:
        rows = read_csv(path)
        if len(rows)!=len(key) or {r["case"] for r in rows}!=set(key):
            raise ValueError("Each reviewer must cover every case exactly once")
        result = {}
        for r in rows:
            if r["decision"] not in decisions or not r["seconds"].isdigit() or int(r["seconds"])<=0 or r["changed_decision"] not in ("yes","no"):
                raise ValueError("Incomplete decision, duration or change field")
            result[r["case"]] = r
        assignments.append(result)
    summaries = {}
    for persona in sorted({k["persona"] for k in key.values()}):
        ids = [i for i,k in key.items() if k["persona"]==persona]
        answers = [(a[i],key[i]) for a in assignments for i in ids]
        summaries[persona] = dict(judgments=len(answers),correct=sum(r["decision"]==k["expected"] for r,k in answers),
            median_seconds=median(int(r["seconds"]) for r,_ in answers),
            reported_decision_changes=sum(r["changed_decision"]=="yes" for r,_ in answers),
            unanimous_cases=sum(len({a[i]["decision"] for a in assignments})==1 for i in ids),cases=len(ids))
    return summaries


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command",required=True)
    build = commands.add_parser("run")
    build.add_argument("folder",type=Path)
    build.add_argument("port",type=int)
    measure = commands.add_parser("score")
    measure.add_argument("key",type=Path)
    measure.add_argument("reviews",nargs="+",type=Path)
    args = parser.parse_args()
    if args.command=="run":
        run(args.folder,args.port)
    else:
        if len(set(p.resolve() for p in args.reviews)) < 2:
            parser.error("Provide at least two independent review files")
        print(json.dumps(score(args.key,args.reviews),indent=2))
