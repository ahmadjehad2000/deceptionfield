"""Read Google Cloud Admin Activity for one provisioned site and project."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

import httpx


def parse_start(text):
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)", text):
        raise ValueError("Expected a UTC RFC3339 timestamp")
    return datetime.fromisoformat(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--project", required=True)
    action = parser.add_subparsers(dest="action", required=True)
    action.add_parser("bind").add_argument("--start", required=True, type=parse_start)
    pull = action.add_parser("collect")
    pull.add_argument("--token-file", required=True, type=Path)
    pull.add_argument("--pages", type=int, choices=range(1, 21), default=5)
    action.add_parser("status")
    events = action.add_parser("events")
    events.add_argument("--limit", type=int, choices=range(1, 101), default=20)
    events.add_argument("--insert-id", help="Match an exact provider insertId within this binding")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", args.project):
        parser.error("Expected an exact Google Cloud project ID")
    os.environ["DECEPTIONFIELD_CONFIG"] = str(args.config.resolve())
    os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"
    import django
    django.setup()
    from .gcp_collection import CollectionError, collect, health, read_page
    from .gcp_models import GcpAuditEvent, GcpAuditSource
    now = datetime.now(timezone.utc)
    if args.action == "bind":
        from .models import Site
        from django.db import IntegrityError
        if args.start > now or not Site.objects.filter(pk=args.site).exists():
            parser.error("Choose an existing site and a past UTC start time")
        try:
            source, _ = GcpAuditSource.objects.get_or_create(project=args.project, defaults={
                "site_id":args.site,"start":args.start,"through":args.start})
        except IntegrityError:
            parser.error("Project binding conflict")
        if source.site_id != args.site or source.start != args.start:
            parser.error("Project already bound to another site or starting cursor")
    else:
        source = GcpAuditSource.objects.filter(site_id=args.site, project=args.project).first()
        if source is None:
            parser.error("No matching site/project binding")
    if args.action == "collect":
        try:
            with httpx.Client(follow_redirects=False, trust_env=False, timeout=httpx.Timeout(10, connect=3)) as client:
                collect(source.pk, lambda body:read_page(client, args.token_file, body), now, args.pages)
        except CollectionError as exc:
            parser.exit(1, f"Collection stopped: {exc}\n")
        source.refresh_from_db()
    if args.action == "events":
        fields = ("insert_id","observed_text","received","ingested","service","method","status_code","projection_sha256")
        records = GcpAuditEvent.objects.filter(source=source)
        if args.insert_id is not None:
            if not 1 <= len(args.insert_id) <= 512:
                parser.error("Expected an insert ID of at most 512 characters")
            records = records.filter(insert_id=args.insert_id)
        result = list(records.order_by("-received", "-pk").values(*fields)[:args.limit])
    else:
        result = health(source, now)
    print(json.dumps(result, default=str, ensure_ascii=True))


if __name__ == "__main__":
    main()
