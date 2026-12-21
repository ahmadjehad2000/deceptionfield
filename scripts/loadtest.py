"""Load test of the manager's ingest path (docs/scale.md): many sensors posting event batches over the real wire API.

Three steps, each against the same manager.toml (DECEPTIONFIELD_CONFIG), on a database you can throw away:

    python scripts/loadtest.py prepare --sensors 50 --out sensors.json
    python scripts/loadtest.py run --url http://127.0.0.1:18720 --sensors-file sensors.json --seconds 60 --workers 16
    python scripts/loadtest.py report --since <the run's start, as printed>

`prepare` enrols sensors in a site "load" (client "load"), each with one HTTP listener and one restricted decoy, and
writes their credentials. `run` needs no Django: each worker thread posts batches of `--batch` events (the contract's
most is 100) as one sensor, from `--peers` distinct public addresses, for `--seconds`, and prints events a second
and request latencies. Every event hits the restricted decoy, so each raises a finding and joins or opens an
incident: the heaviest path ingest has. `report` counts what the manager made of them and how far the worker's
deliveries got. Nothing here is sent anywhere but the manager named.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

SITE = CLIENT = "load"


def _django():
    if "DECEPTIONFIELD_CONFIG" not in os.environ:
        sys.exit("Set DECEPTIONFIELD_CONFIG to the manager.toml of a throwaway database")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "deceptionfield.settings")
    import django
    django.setup()


def prepare(args):
    _django()
    from deceptionfield import services
    from deceptionfield.bootstrap import ensure_default_client
    from deceptionfield.models import Client, Sensor, Site
    organization = ensure_default_client().organization
    client, _ = Client.objects.get_or_create(slug=CLIENT, defaults={"name": "Load test", "organization": organization})
    # One site takes its events one batch at a time (admission holds the site's lock), so --sites N spreads the
    # sensors over N sites to measure what several managers add.
    sites = _sites(args.sites)
    for site in sites:
        Site.objects.get_or_create(name=site, defaults={"client": client})
    out = []
    for n in range(args.sensors):
        site = sites[n % len(sites)]
        name = f"load-{n:04d}" if len(sites) == 1 else f"{site}-{n:04d}"
        Sensor.objects.filter(pk=name).delete()
        token = services.enroll(site, name, "default")
        manifest = {"schema_version": 1, "site": site, "sensor": name, "assets": {"page": "Synthetic."},
                    "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
                    "placements": [{"id": "payroll", "listener": "web", "asset": "page", "title": "Payroll export",
                                    "audience": "restricted", "owner": "Finance", "path": "/payroll"}]}
        sensor = services.change(name, "apply", "loadtest", manifest=services.validate_manifest(manifest))
        out.append({"name": name, "token": token, "revision": sensor.desired_id})
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f)
    os.chmod(args.out, 0o600)
    print(f"{len(out)} sensors enrolled; credentials in {args.out}")


def _sites(count):
    return [SITE] if count <= 1 else [f"{SITE}-{n}" for n in range(1, count + 1)]


def _peers(count, seed):
    rng = random.Random(seed)
    nets = (81, 2, 5, 31, 37, 46, 62, 77, 85, 91, 94, 109, 151, 176, 185, 188, 193, 212, 213, 217)
    return [f"{rng.choice(nets)}.{rng.randrange(1, 255)}.{rng.randrange(0, 256)}.{rng.randrange(1, 255)}"
            for _ in range(count)]


def run(args):
    with open(args.sensors_file, encoding="utf-8") as f:
        sensors = json.load(f)
    peers = _peers(args.peers, args.seed)
    stop = time.monotonic() + args.seconds
    lock = threading.Lock()
    latencies, accepted, failures = [], [0], {}
    started = datetime.now(timezone.utc)

    def worker(index):
        rng = random.Random(args.seed + index)
        sensor = sensors[index % len(sensors)]
        url = args.url.rstrip("/") + "/wire/events/"
        headers = {"Authorization": f"Bearer {sensor['token']}", "Content-Type": "application/json"}
        while time.monotonic() < stop:
            now = datetime.now(timezone.utc).isoformat()
            events = [{"version": 1, "id": str(uuid.uuid4()), "revision": sensor["revision"], "observed": now,
                       "listener": "web", "peer": rng.choice(peers), "placement": "payroll", "action": "GET",
                       "outcome": "served"} for _ in range(args.batch)]
            body = json.dumps({"events": events}).encode()
            began = time.monotonic()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=60) as answer:
                    got = json.load(answer).get("accepted", 0)
                ok = True
            except (urllib.error.URLError, OSError, ValueError) as error:
                ok, got = False, 0
                kind = f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
            spent = time.monotonic() - began
            with lock:
                latencies.append(spent)
                accepted[0] += got if isinstance(got, int) else len(events)
                if not ok:
                    failures[kind] = failures.get(kind, 0) + 1

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(args.workers)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - t0
    ordered = sorted(latencies) or [0.0]

    def pct(p):
        return ordered[min(len(ordered) - 1, int(p / 100 * len(ordered)))] * 1000

    print(json.dumps({"started": started.isoformat(), "seconds": round(elapsed, 1), "workers": args.workers,
                      "sensors": len(sensors), "batch": args.batch, "peers": args.peers, "requests": len(latencies),
                      "events_accepted": accepted[0], "events_per_second": round(accepted[0] / elapsed, 1),
                      "latency_ms": {"p50": round(pct(50), 1), "p95": round(pct(95), 1), "p99": round(pct(99), 1),
                                     "mean": round(statistics.fmean(ordered) * 1000, 1)},
                      "failures": failures}, indent=2))


def report(args):
    _django()
    from django.db.models import Count

    from deceptionfield.models import Delivery, Finding, Incident, Observation
    since = datetime.fromisoformat(args.since)
    rows = Observation.objects.filter(sensor__site__client_id=CLIENT, ingested__gte=since)
    print(json.dumps({
        "observations": rows.count(),
        "findings": Finding.objects.filter(evidence__in=rows).count(),
        "incidents": Incident.objects.filter(site__client_id=CLIENT, last_seen__gte=since).count(),
        "deliveries": dict(Delivery.objects.filter(due__gte=since).values_list("state").annotate(n=Count("pk"))),
    }, indent=2, default=str))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="step", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--sensors", type=int, default=50)
    p.add_argument("--out", default="sensors.json")
    p.add_argument("--sites", type=int, default=1, help="Spread the sensors over this many sites")
    r = sub.add_parser("run")
    r.add_argument("--url", required=True)
    r.add_argument("--sensors-file", default="sensors.json")
    r.add_argument("--seconds", type=float, default=60)
    r.add_argument("--workers", type=int, default=16)
    r.add_argument("--batch", type=int, default=100, choices=range(1, 101), metavar="1-100")
    r.add_argument("--peers", type=int, default=5000)
    r.add_argument("--seed", type=int, default=7)
    s = sub.add_parser("report")
    s.add_argument("--since", required=True)
    args = parser.parse_args(argv)
    {"prepare": prepare, "run": run, "report": report}[args.step](args)


if __name__ == "__main__":
    main()
