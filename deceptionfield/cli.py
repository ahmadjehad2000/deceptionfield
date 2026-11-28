import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import sys


def main():
    parser = argparse.ArgumentParser(prog="deceptionfield")
    parser.add_argument("--config", required=True, type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    compare_index = commands.add_parser("reconcile-hour", help="Read indexed event UUIDs as a JSON array on stdin")
    for field in ("site","start","end"):
        compare_index.add_argument(field)
    commands.add_parser("migrate")
    rotation = commands.add_parser("accept-archive-rotation", help="Validate an isolated NDJSON rotation")
    rotation.add_argument("path", type=Path, help="Configured output path")
    rotation.add_argument("previous", type=Path, help="Previous intact output at its rotated location")
    checkpoint = commands.add_parser("archive-checkpoint", help="Capture an offline archive integrity checkpoint")
    checkpoint.add_argument("path", type=Path)
    checkpoint.add_argument("--sequence", type=int, required=True)
    checkpoint.add_argument("--output", type=Path, required=True)
    adopt = commands.add_parser("adopt-restored-archive", help="Admit a byte-identical restored archive under a new inode")
    adopt.add_argument("path", type=Path)
    for option in ("checkpoint", "signature", "public-key"):
        adopt.add_argument("--" + option, type=Path, required=True)
    adopt.add_argument("--latest-sha256", required=True)
    adopt.add_argument("--latest-sequence", type=int, required=True)
    adopt.add_argument("--max-age-seconds", type=int, required=True)
    legacy_receipt = commands.add_parser("reconcile-legacy-archive", help="Confirm a held legacy append from an exact retained row")
    legacy_receipt.add_argument("delivery", type=int)
    legacy_receipt.add_argument("--file", type=Path, required=True)
    legacy_receipt.add_argument("--offset", type=int, required=True)
    legacy_receipt.add_argument("--sha256", required=True)
    commands.add_parser("sensor")
    commands.add_parser("check")
    legacy=commands.add_parser("legacy-import")
    legacy.add_argument("copy",type=Path)
    legacy.add_argument("site")
    legacy.add_argument("source_id")
    retention=commands.add_parser("retention")
    retention.add_argument("site")
    retention.add_argument("days",type=int)
    retention.add_argument("--execute",action="store_true")
    stage=commands.add_parser("stage")
    stage.add_argument("group")
    stage.add_argument("file",type=Path)
    stage_mode = stage.add_mutually_exclusive_group()
    stage_mode.add_argument("--preview", action="store_true", help="Show the target set and change digest")
    stage_mode.add_argument("--expect-plan", metavar="SHA256", help="Apply only the reviewed group and generations")
    quota=commands.add_parser("quota")
    quota.add_argument("site")
    quota.add_argument("max_observations",type=int)
    run = commands.add_parser("manager")
    run.add_argument("--bind", default="127.0.0.1")
    run.add_argument("--port", type=int, default=18720)
    commands.add_parser("worker").add_argument("--once",action="store_true")
    commands.add_parser("intel-worker").add_argument("--once",action="store_true")
    search = commands.add_parser("verify")
    for field in ("destination","sensor","event_id"):
        search.add_argument(field)
    receipt = commands.add_parser("receipt")
    for field in ("site", "destination", "sensor", "event_id"):
        receipt.add_argument(field)
    receipt.add_argument("--request", action="store_true")
    report = commands.add_parser("public-report")
    for field in ("site", "start", "end"):
        report.add_argument(field)
    report.add_argument("--interval", choices=["hour", "day"], default="hour")
    user = commands.add_parser("user")
    for field in ("username","site"):
        user.add_argument(field)
    user.add_argument("role",choices=["viewer","analyst","engineer","operator"])
    for name in ("enroll","rotate","revoke","reset","retire","rollback","status"):
        cmd = commands.add_parser(name)
        cmd.add_argument("name")
        if name == "enroll":
            cmd.add_argument("site")
            cmd.add_argument("--group",default="default")
        if name in ("rotate","enroll"):
            cmd.add_argument("--out", required=True,type=Path)
        if name == "rollback":
            cmd.add_argument("revision",type=int)
    for name in ("validate","plan","apply"):
        commands.add_parser(name).add_argument("file",type=Path)
    compare = commands.add_parser("compare-scenarios")
    compare.add_argument("file", type=Path)
    compare.add_argument("scenarios", type=Path)
    replay = commands.add_parser("test-exceptions")
    replay.add_argument("file", type=Path)
    replay.add_argument("--cases", type=Path)
    for preview_cmd in (compare, replay):
        preview_cmd.add_argument("--json", action="store_true", help="Emit compact JSON (default: indented JSON)")
    token = commands.add_parser("issue-token")
    token.add_argument("--out",required=True,type=Path)
    credential = commands.add_parser("issue-decoy-credential", help="Create a synthetic bearer accepted only by a matching decoy")
    credential.add_argument("--out", required=True, type=Path)
    pack = commands.add_parser("pack", help="Preview or apply a site-signed document pack")
    pack.add_argument("operation", choices=("preview", "apply"))
    for name in ("site", "sensor", "key"):
        pack.add_argument(name)
    pack.add_argument("file", type=Path)
    pack.add_argument("signature", type=Path)
    pack.add_argument("--generation", type=int)
    microsoft = commands.add_parser("microsoft", help="Manage Microsoft audit placements")
    microsoft.add_argument("operation", choices=("register","status","poll","drain","retire","verify","acknowledge-gap"))
    microsoft.add_argument("profile")
    microsoft.add_argument("--event-id")
    args = parser.parse_args()
    path = args.config.resolve(strict=True)
    if args.action == "sensor":
        from .sensor import serve
        return serve(path)
    os.environ["DECEPTIONFIELD_CONFIG"] = str(path)
    os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"
    import django
    django.setup()
    from django.core.management import call_command
    from django.contrib.auth import get_user_model
    from django.db import transaction
    from .models import Membership, Site, Sensor
    from .services import change, digest, enroll, issue_bootstrap, parse_manifest, preview
    if args.action == "microsoft":
        from django.core.exceptions import ObjectDoesNotExist
        from .microsoft import command
        try:
            print(json.dumps(command(args, getpass.getuser())))
        except (ValueError, KeyError, ObjectDoesNotExist) as exc:
            parser.exit(2, f"Microsoft placement operation failed: {exc}\n")
        return
    if args.action == "pack":
        from .packs import command
        try:
            print(json.dumps(command(args, getpass.getuser()), indent=2))
        except (ValueError, OSError, Sensor.DoesNotExist, RecursionError):
            parser.exit(2, "Invalid pack, signature, scope or deployment generation. Preview again.\n")
        return
    if args.action == "migrate":
        from django.core.management import CommandError
        from .upgrade_namespace import migrate
        try:
            migrate()
        except CommandError as error:
            parser.exit(2,f"{error}\n")
    elif args.action == "check":
        call_command("check")
    elif args.action == "reconcile-hour":
        from .operations import reconcile
        from .public_report import utc_bound
        print(json.dumps(reconcile(args.site,utc_bound(args.start),utc_bound(args.end),json.load(sys.stdin))))
    elif args.action == "accept-archive-rotation":
        from .ndjson import accept_rotation
        accept_rotation(args.path.absolute(), args.previous.absolute())
        print("Verified predecessor and accepted the empty replacement")
    elif args.action in ("archive-checkpoint", "adopt-restored-archive", "reconcile-legacy-archive"):
        from .archive_recovery import archive_checkpoint, reconcile_legacy
        operation = reconcile_legacy if args.action == "reconcile-legacy-archive" else archive_checkpoint
        print(json.dumps(operation(args)))
    elif args.action == "manager":
        from django.core.wsgi import get_wsgi_application
        from waitress import serve
        serve(get_wsgi_application(),host=args.bind,port=args.port,max_request_body_size=524288)
    elif args.action == "worker":
        from .export import worker
        worker(args.once)
    elif args.action == "intel-worker":
        from .export import worker
        from .intelligence import dispatch
        worker(args.once, dispatch)
    elif args.action == "verify":
        from .export import verify
        found=verify(args.destination,args.sensor,args.event_id)
        print("Found at destination" if found else "Search did not find this event")
        if not found:
            raise SystemExit(2)
    elif args.action == "receipt":
        from .models import Delivery
        from .receipts import searchable, request_search
        from django.conf import settings
        job = Delivery.objects.filter(evidence__sensor__site_id=args.site, evidence__sensor_id=args.sensor,
                                      evidence__event_id=args.event_id, destination=args.destination).first()
        if job is None:
            parser.error("No such delivery in the selected site")
        cfg = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
        if args.request and not job.verified:
            if not searchable(job, cfg):
                parser.error("This delivery is ineligible for readback")
            request_search(job, getpass.getuser(), authority="local-manager")
        task = job.searchrequest_set.order_by("-pk").first()
        print(json.dumps({"delivery": job.state, "receipt": job.receipt,
                          "verified": job.verified.isoformat() if job.verified else None,
                          "search": task.result or "queued" if task else None,
                          "attempts": task.attempts if task else 0,
                          "scheduled": bool(task and task.completed is None)}))
    elif args.action == "public-report":
        from .public_report import report, utc_bound
        try:
            print(json.dumps(report(args.site, utc_bound(args.start), utc_bound(args.end), args.interval), indent=2))
        except ValueError as exc:
            parser.error(str(exc))
    elif args.action == "user":
        password = os.environ.get("RF_NEW_PASSWORD") or getpass.getpass("New user password: ")
        if not password:
            parser.error("A password is required")
        with transaction.atomic():
            account = get_user_model().objects.create_user(args.username,password=password)
            Membership.objects.create(user=account,site=Site.objects.get_or_create(pk=args.site)[0],role=args.role)
    elif args.action in ("enroll","rotate","issue-token","issue-decoy-credential"):
        key_file=os.open(args.out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(key_file,"w",encoding="ascii") as f, transaction.atomic():
            if args.action == "enroll":
                token = enroll(args.site,args.name,args.group)
            else:
                token = secrets.token_urlsafe(32)
                if args.action == "issue-decoy-credential":
                    token = "dfdecoy_" + secrets.token_hex(32)
                    print("credential_digest:", digest(token))
                elif args.action == "rotate":
                    sensor = Sensor.objects.select_for_update().get(pk=args.name)
                    token = issue_bootstrap(sensor)
                else:
                    print("token_digest:",digest(token))
            f.write(token)
            f.flush()
            os.fsync(f.fileno())
    elif args.action == "revoke":
        if not Sensor.objects.filter(pk=args.name).update(
                credential="!" + secrets.token_hex(31), bootstrap_hash=None, bootstrap_expires=None):
            parser.error("Unknown sensor")
    elif args.action=="legacy-import":
        from .maintenance import legacy_import
        print(json.dumps(legacy_import(args.copy,args.site,args.source_id)))
    elif args.action=="retention":
        from .maintenance import retain
        print(json.dumps(retain(args.site,args.days,args.execute)))
    elif args.action=="stage":
        from .services import stage_group
        manifest=parse_manifest(args.file.read_text("utf-8"))
        try:
            plan = stage_group(args.group, manifest, getpass.getuser(), preview=args.preview,
                               expected_plan=args.expect_plan)
        except (Site.DoesNotExist, ValueError) as exc:
            parser.exit(2, f"Stage stopped: {exc}\n")
        if args.preview:
            print(json.dumps(plan, indent=2))
        else:
            for target in plan["targets"]:
                print(target["sensor"], "requested revision", target["requested_revision"])
    elif args.action=="quota":
        if args.max_observations<1:
            parser.error("Quota must be positive")
        site=Site.objects.get(pk=args.site)
        site.quota=args.max_observations
        site.save(update_fields=["quota"])
    elif args.action in ("compare-scenarios", "test-exceptions"):
        from .planning import compare_scenarios, test_exceptions
        import yaml

        def read_input(file, limit):
            with file.open("rb") as handle:
                data = handle.read(limit + 1)
            if len(data) > limit:
                raise ValueError(f"{file.name} exceeds the input limit.")
            return data.decode("utf-8-sig")

        try:
            manifest = parse_manifest(read_input(args.file, 128000))
            sensor = Sensor.objects.select_related("desired").get(pk=manifest["sensor"], site_id=manifest["site"])
            if args.action == "compare-scenarios":
                result = compare_scenarios(sensor, manifest, read_input(args.scenarios, 16384))
            else:
                selection = read_input(args.cases, 8192) if args.cases else None
                result = test_exceptions(sensor, manifest, selection)
        except (OSError, ValueError, Sensor.DoesNotExist, yaml.YAMLError) as exc:
            parser.error(str(exc))
        print(json.dumps(result, indent=None if args.json else 2))
    elif args.action in ("validate","plan","apply"):
        manifest = parse_manifest(args.file.read_text("utf-8"))
        if args.action == "validate":
            print("Valid manifest version 1")
            return
        sensor = Sensor.objects.get(pk=manifest["sensor"],site_id=manifest["site"])
        if args.action == "plan":
            print(preview(sensor,manifest) or "No changes")
            return
        sensor = change(sensor.pk,"apply",getpass.getuser(),manifest=manifest)
        print(f"Requested revision {sensor.desired_id} · generation {sensor.generation}")
    elif args.action == "status":
        sensor = Sensor.objects.get(pk=args.name)
        print(json.dumps({"sensor":sensor.pk,"desired":sensor.desired_id,"retired":sensor.retired,
                          "generation":sensor.generation,"reported_at":str(sensor.seen),"last_report":sensor.report}))
    else:
        sensor = change(args.name,args.action,getpass.getuser(),revision=getattr(args,"revision",None))
        print(f"{args.action} requested · generation {sensor.generation}")


if __name__ == "__main__":
    main()

