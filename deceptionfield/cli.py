import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import sys


def _slug(value):
    if not value.strip():
        raise argparse.ArgumentTypeError("a non-empty slug is required")
    return value


def run_tenancy(args):
    from django.contrib.auth import get_user_model
    from django.utils import timezone
    from . import health, tenancy
    from .models import Client, Sensor

    actor = tenancy.SystemActor(f"cli:{getpass.getuser()}")
    try:
        if args.action == "client" and args.sub == "list":
            rows = [{"slug": c.slug, "name": c.name, "archived": c.archived,
                     "sites": sorted(c.site_set.values_list("name", flat=True))} for c in Client.objects.order_by("slug")]
            if args.json:
                print(json.dumps(rows))
            else:
                for row in rows:
                    print(f"{row['slug']}\t{row['name']}\t{'archived' if row['archived'] else 'active'}\t{len(row['sites'])} sites")
        elif args.action == "sensors":
            if args.client and not Client.objects.filter(pk=args.client).exists():
                raise ValueError(f"There is no client called {args.client}")
            now = timezone.now()
            sensors = Sensor.objects.exclude(credential__startswith="!").select_related("site").order_by("site__client_id", "name")
            if args.client:
                sensors = sensors.filter(site__client_id=args.client)
            rows = [{"name": s.pk, "client": s.site.client_id, "site": s.site_id, "group": s.group,
                     "state": health.sensor_state(s, now), "mode": health.sensor_mode(s),
                     "seen": s.seen.isoformat() if s.seen else None,
                     "version": (health.agent_block(s) or {}).get("version")} for s in sensors]
            if args.json:
                print(json.dumps(rows))
            else:
                for row in rows:
                    print("\t".join(str(row[key] or "-") for key in ("name", "client", "site", "group", "state", "mode",
                                                                     "seen", "version")))
        elif args.action == "client":
            if args.sub == "create":
                tenancy.create_client(actor, args.slug, args.name)
                print(f"Created client {args.slug}")  # Every change says what it did (OPS-004).
            elif args.sub == "quota":
                tenancy.set_client_quota(actor, args.slug, args.quota)
                print(f"Client {args.slug}: at most {args.quota} retained observations")
            elif args.sub == "unarchive":
                tenancy.unarchive_client(actor, args.slug)
                print(f"Unarchived client {args.slug}")
            else:
                tenancy.archive_client(actor, args.slug)
                print(f"Archived client {args.slug}; `client unarchive {args.slug}` brings it back")
                if args.slug == "default":  # The client a single-mode install was made with (OPS-011).
                    print("warning: default is the client the install was created with; its sites grant nothing "
                          "and its sensors are refused until it is unarchived", file=sys.stderr)
        elif args.action == "site":
            if args.sub == "keep":
                from . import room
                days = None if args.days == "all" else int(args.days) if args.days.isdigit() else 0
                room.set_keep(actor, args.slug, days)
                print(f"Site {args.slug}: keeps hits " + (f"for {days} days" if days else "until it is full"))
            else:
                site = tenancy.create_site(actor, args.client, args.slug)
                print(f"Created site {site.name} for client {args.client}")
        elif args.action == "org":
            tenancy.set_mode(actor, args.mode)
            print(f"Organization mode: {args.mode}")
        else:
            username = args.username
            try:
                user = get_user_model().objects.get(username=username)
            except get_user_model().DoesNotExist:
                raise ValueError(f"Unknown user: {username}") from None
            if args.action == "grant":
                tenancy.grant(actor, user, org_role=args.org_role, client=args.client, client_role=args.client_role,
                              site=args.site, site_role=args.site_role)
                print(f"Granted {username}: " + ", ".join(
                    part for part in (args.org_role and f"organization {args.org_role}",
                                      args.client_role and f"client {args.client} {args.client_role}",
                                      args.site_role and f"site {args.site} {args.site_role}") if part))
            else:
                tenancy.revoke(actor, user, org=args.org, client=args.client, site=args.site)
                print(f"Revoked {username}'s " + ("organization role" if args.org else
                                                    f"access to client {args.client}" if args.client else
                                                    f"access to site {args.site}"))
    except (PermissionError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


def run_enroll_token(args):
    """Make an enrolment token on the host, so a script can enrol agents without a console account. It goes to a new
    file only its owner reads, or, asked for with `-`, to standard output for the script to keep."""
    from . import enrollment
    from .tenancy import SystemActor

    try:
        path = None if args.out == "-" else os.open(args.out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    try:
        start, manifest = args.starts_with, None
        if start not in ("plan", "nothing"):
            start, manifest = "manifest", Path(args.starts_with).read_text("utf-8")
        made = enrollment.issue(SystemActor(f"cli:{getpass.getuser()}"), args.client, args.site,
                                kind="fleet" if args.fleet else "single", max_uses=args.fleet, days=args.days,
                                start=start, manifest=manifest, group=args.group)
        if path is None:
            print(made["token"])
        else:
            os.write(path, made["token"].encode())
    except BaseException as error:
        if path is not None:  # Created above, so it is ours; none is kept for a token that was not made.
            os.close(path)
            os.unlink(args.out)
        if isinstance(error, (PermissionError, ValueError, OSError)):
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(1) from None
        raise
    if path is not None:
        os.close(path)
    print(f"Enrolment token for site {made['site']}, {made['max_uses']} use{'s' * (made['max_uses'] != 1)}, until "
          f"{made['expires'].isoformat(timespec='minutes')}" + (f": written to {args.out}" if path is not None else ""),
          file=sys.stderr if path is None else sys.stdout)


def queue_canary_hit(ident, kind, source, detail):
    """Hand a candidate canary hit to the recorder URL hits use; it never waits. Unknown or disabled: ignored."""
    from functools import partial

    from . import canaries, canaryhttp
    canaryhttp.recorder.submit(partial(canaries.record, ident, kind, source, detail))


DRAIN_TIMEOUT = 5  # Seconds canary-dns spends recording queued hits after it stops answering.


def active_dns_idents():
    """The idents of the active DNS tokens: the set canary-dns records hits for."""
    from .canaries import VIA
    from .models import CanaryToken
    return list(CanaryToken.objects.filter(kind__in=VIA["dns"], state="active").values_list("ident", flat=True))


def _load_active_dns_idents():
    from django.db import close_old_connections

    close_old_connections()  # The loader's thread lives outside any request: check its connection as one would.
    try:
        return active_dns_idents()
    finally:
        close_old_connections()


def run_canary_dns(args):
    import logging
    import signal
    import threading

    from . import canarydns, canaryhttp

    try:
        zone = canarydns.Zone.from_env(os.environ)
        bind = canarydns.parse_bind(args.bind)
    except ValueError as exc:
        print(f"canary-dns: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    from .upkeep import log_to_stderr  # basicConfig would do nothing: upkeep already put handlers on the root.
    log_to_stderr(logging.INFO)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    idents = canarydns.KnownIdents(_load_active_dns_idents)
    idents.refresh()  # Before the first answer, so tokens that exist now are recorded from the start.
    idents.start(stop)
    try:
        canarydns.serve(bind, zone, canarydns.only_known(idents, queue_canary_hit), stop)
    except OSError as exc:
        print(f"canary-dns: cannot listen on {args.bind}: {exc.strerror or exc}", file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        # A clean stop records what is queued, for DRAIN_TIMEOUT at most; a hard kill loses it.
        left = canaryhttp.recorder.drain(timeout=DRAIN_TIMEOUT)
        if left:
            logging.getLogger(__name__).warning("canary-dns stopped with %d canary hits unrecorded", left)


def run_canary_smtp(args):
    """`canary-smtp`: the mail server of email tokens' addresses under DF_CANARY_DNS_ZONE."""
    import asyncio
    import logging
    import signal

    from django.conf import settings

    from . import canarydns, canaryhttp, canarysmtp

    zone = settings.CANARY_DNS_ZONE
    if not zone:
        print("canary-smtp: set DF_CANARY_DNS_ZONE: email tokens' addresses are under it", file=sys.stderr)
        raise SystemExit(1)
    try:
        bind = canarydns.parse_bind(args.bind)
    except ValueError as exc:
        print(f"canary-smtp: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    from .upkeep import log_to_stderr  # basicConfig would do nothing: upkeep already put handlers on the root.
    log_to_stderr(logging.INFO)
    idents = canarydns.KnownIdents(_load_active_email_idents)
    idents.refresh()

    async def main():
        stop = asyncio.Event()
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
        import threading
        stopped = threading.Event()
        idents.start(stopped)
        try:
            await canarysmtp.serve(bind, zone, idents.__contains__,
                                   lambda ident, source, detail: queue_canary_hit(ident, "email", source, detail), stop)
        finally:
            stopped.set()

    try:
        asyncio.run(main())
    except OSError as exc:
        print(f"canary-smtp: cannot listen on {args.bind}: {exc.strerror or exc}", file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        pass
    finally:
        left = canaryhttp.recorder.drain(timeout=DRAIN_TIMEOUT)
        if left:
            logging.getLogger(__name__).warning("canary-smtp stopped with %d canary hits unrecorded", left)


def _load_active_email_idents():
    from django.db import close_old_connections

    from .models import CanaryToken
    close_old_connections()
    try:
        return list(CanaryToken.objects.filter(kind="email", state="active").values_list("ident", flat=True))
    finally:
        close_old_connections()


def run_research_export(args):
    """`research export`: what decoys learned (sign-ins, sessions), every client's or one client's. The
    cleartext passwords only with --passwords; the command runs with the manager's own secret."""
    from datetime import datetime, timezone

    from . import research
    from .models import Client

    if args.client and not Client.objects.filter(pk=args.client).exists():  # Not an empty export (OPS-150).
        raise ValueError(f"Unknown client: {args.client}")
    clients = [args.client] if args.client else list(Client.objects.values_list("pk", flat=True))
    try:
        since = datetime.strptime(args.since, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.since else None
    except ValueError:
        raise ValueError(f"--since is a date as YYYY-MM-DD, not {args.since!r}") from None
    text = research.export(clients, since, args.passwords, args.format)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        args.out.chmod(0o600)
    else:
        sys.stdout.write(text)


def run_usage_export(args):
    """`usage export`: every client's months (archived clients too), or one client's, as CSV."""
    from . import usage
    from .models import Client

    try:
        first, last = usage.month_range(args.first, args.last)
        clients = list(Client.objects.filter(pk=args.client) if args.client else Client.objects.all())
        if args.client and not clients:
            raise ValueError(f"Unknown client: {args.client}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    text = usage.to_csv(usage.monthly(clients, first, last))
    if args.out:
        args.out.write_text(text, "utf-8", newline="")
    else:
        sys.stdout.write(text)


def run_report(args):
    """`report`: render a finished month's report at once and write the PDF, without an AI narrative (only the AI
    worker calls a provider). No report row is stored or changed; the console's reports are the workers'."""
    from django.utils import timezone

    from . import reports, usage
    from .models import Client

    now = timezone.now()
    try:
        month = usage.parse_month(args.month)
        client = Client.objects.filter(pk=args.client).first()
        if client is None:
            raise ValueError(f"Unknown client: {args.client}")
        reports.check(client, month, now)
        out = args.out or Path(f"{client.slug}-{usage.month_text(month)}.pdf")
        if not out.resolve().parent.is_dir():  # Said before the render, not as a traceback after it (OPS-047).
            raise ValueError(f"No such folder: {out.resolve().parent}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    try:
        out.write_bytes(reports.document(client, month, now, narrate=False)[1])
    except OSError as exc:
        print(f"error: cannot write {out}: {exc.strerror}", file=sys.stderr)
        raise SystemExit(1) from None
    print(out)


def run_detections(args):
    """`detections validate|sync|export DIR`: exit 1 naming the file and line of the first invalid detection."""
    from . import detections
    if not args.directory.is_dir() and args.sub != "export":
        print(f"error: {args.directory} is not a folder", file=sys.stderr)
        raise SystemExit(1)
    if args.sub == "validate":
        problems = detections.validate_files(args.directory)
        for path, error in problems:
            print(f"{path}:{error.line or 1}: {error}", file=sys.stderr)
        count = len(detections.paths(args.directory))
        print(f"{count - len(problems)} of {count} detections valid")
        if problems:
            raise SystemExit(1)
    elif args.sub == "sync":
        try:
            counts = detections.sync(args.directory, f"cli:{getpass.getuser()}", prune=args.prune)
        except detections.Invalid as error:
            print(f"error: {error}" + (f" (line {error.line})" if error.line else ""), file=sys.stderr)
            raise SystemExit(1) from None
        print(", ".join(f"{n} {what}" for what, n in counts.items()))
    else:
        print(f"{detections.export(args.directory)} detections written to {args.directory}")


def _new_password():
    """A new password: DF_NEW_PASSWORD, or typed twice."""
    given = os.environ.get("DF_NEW_PASSWORD")
    if given:
        return given
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Again: "):
        raise ValueError("The two passwords differ")
    return first


def _parser():
    parser = argparse.ArgumentParser(prog="deceptionfield", epilog="An expected failure prints one `error:` line and "
                                     "exits 1; set DF_DEBUG=1 for the traceback.")
    parser.add_argument("--config", type=Path, help="The manager (or sensor) config file, manager.toml")
    commands = parser.add_subparsers(dest="action", required=True, metavar="COMMAND")
    # Every command has a line of help (OPS-001).
    commands.add_parser("migrate", help="Apply the database migrations")
    init = commands.add_parser("init", help="Write a new install's config, keys and secrets into a folder")
    init.add_argument("base", type=Path)
    init.add_argument("--host", action="append", default=[])
    init.add_argument("--first-run", action="store_true", help="Do not create operator.pass; make the first administrator with a setup code")
    init.add_argument("--fetch", action="store_true", help="Turn on payload fetching through Tor ([fetch] enabled)")
    init.add_argument("--ssh", action="store_true", help="Point the sensor at the Cowrie SSH decoy and its log")
    init.add_argument("--public-url", help="The public entry point's address (https://DF_PUBLIC_HOST); add its host with --host")
    init.add_argument("--secure-cookies", action="store_true", help="Sign-in cookies over HTTPS only (a public console)")
    init.add_argument("--capture", choices=["research", "standard"],
                      help="The organization's capture level; research (the default) writes nothing")
    setup = commands.add_parser("setup", help="First start: migrate, create the operator and enrol the first sensor")
    setup.add_argument("--sample", type=Path)
    setup.add_argument("--sensor-key-out", type=Path)
    setup.add_argument("--first-run", action="store_true", help="Do not create the operator user; make the first administrator with a setup code")
    client = commands.add_parser("client", help="Create, list, archive and set quotas of clients").add_subparsers(
        dest="sub", required=True, metavar="ACTION")
    created = client.add_parser("create", help="Create a client")
    created.add_argument("slug")
    created.add_argument("--name", required=True, help="The name people read: reports, usage and the console")
    client.add_parser("list", help="List the clients").add_argument("--json", action="store_true")
    client.add_parser("archive", help="Archive a client: its sites grant nothing, its sensors are refused"
                      ).add_argument("slug")
    client.add_parser("unarchive", help="Bring an archived client back").add_argument("slug")
    client_quota = client.add_parser("quota", help="Set a client's retained-observation quota (all its sites together)")
    client_quota.add_argument("slug")
    client_quota.add_argument("quota", type=int)
    token = commands.add_parser("enroll-token", help="Make a token that enrols agents on a client's site, from a script")
    token.add_argument("client")
    token.add_argument("site", help="An existing site of the client, or a new one's short name")
    token.add_argument("--out", required=True, metavar="FILE", help="A new file for the token, or - for standard output")
    token.add_argument("--fleet", type=int, metavar="N", help="A token for up to N agents instead of one")
    token.add_argument("--days", type=int, help="How long a fleet token lasts")
    token.add_argument("--starts-with", default="plan", metavar="plan|nothing|FILE",
                       help="What its agents serve first: the client's plan, nothing, or a manifest in YAML")
    token.add_argument("--group", default="agent", help="The group its agents join")
    sensors_list = commands.add_parser("sensors", help="List the sensors and agents, their state and version").add_subparsers(
        dest="sub", required=True, metavar="ACTION").add_parser("list", help="One line each: name, client, site, group,"
                                                                " state, mode, last seen, version")
    sensors_list.add_argument("--client", help="Only this client's")
    sensors_list.add_argument("--json", action="store_true")
    site_cmd = commands.add_parser("site", help="Create a client's sites, and say how long they keep hits").add_subparsers(dest="sub", required=True,
                                                                                       metavar="ACTION")
    site_create = site_cmd.add_parser("create", help="Create a site of a client")
    site_create.add_argument("client")
    site_create.add_argument("slug")
    site_keep = site_cmd.add_parser("keep", help="Keep a site's hits for a number of days, or `all`")
    site_keep.add_argument("slug", metavar="site")
    site_keep.add_argument("days", help="1 to 3650, or `all`: until the site is full")
    grant = commands.add_parser("grant", help="Give an account an organization, client or site role")
    grant.add_argument("username")
    grant.add_argument("--org-role", choices=["mssp_admin", "mssp_analyst"])
    grant.add_argument("--client")
    grant.add_argument("--client-role", choices=["client_admin", "client_viewer"])
    grant.add_argument("--site")
    grant.add_argument("--site-role", choices=["viewer", "analyst", "engineer", "operator"])
    access_revoke = commands.add_parser("revoke-access", help="Take an organization, client or site role away")
    access_revoke.add_argument("username")
    target = access_revoke.add_mutually_exclusive_group(required=True)
    target.add_argument("--org", action="store_true")
    target.add_argument("--client", type=_slug)
    target.add_argument("--site", type=_slug)
    commands.add_parser("org", help="Set the organization mode").add_subparsers(
        dest="sub", required=True, metavar="ACTION").add_parser("mode", help="single or mssp").add_argument(
        "mode", choices=["single", "mssp"])
    commands.add_parser("sensor", help="Run the Python sensor with --config sensor.toml")
    commands.add_parser("check", help="Check the install: Django's checks, migrations, destination profiles, files")
    commands.add_parser("setup-code", help="Print a one-time code for creating the first administrator")
    commands.add_parser("passwd", help="Set an account's password (from DF_NEW_PASSWORD or asked) and end its sessions"
                        ).add_argument("username")
    commands.add_parser("mfa-reset", help="Clear an account's second factors; its next sign-in sets a new one").add_argument("username")
    legacy=commands.add_parser("legacy-import", help="Import a legacy SQLite copy's events into a site")
    legacy.add_argument("copy",type=Path)
    legacy.add_argument("site")
    legacy.add_argument("source_id")
    retention=commands.add_parser("retention", help="Count, or with --execute delete, a site's observations older than DAYS")
    retention.add_argument("site")
    retention.add_argument("days",type=int,help="1 to 36500")
    retention.add_argument("--execute",action="store_true")
    stage=commands.add_parser("stage", help="Apply a manifest to every active sensor of a site group")
    stage.add_argument("group")
    stage.add_argument("file",type=Path)
    quota=commands.add_parser("quota", help="Set a site's retained-observation quota")
    quota.add_argument("site")
    quota.add_argument("max_observations",type=int)
    run = commands.add_parser("manager", help="Serve the manager: API, console and the sensors' wire")
    run.add_argument("--bind", default="127.0.0.1")
    run.add_argument("--port", type=int, default=18720)
    run.add_argument("--only", choices=("all", "public", "console"), default="all",
                     help="public: canary links, agent sync and downloads alone; console: everything else")
    canary_dns = commands.add_parser("canary-dns", help="Answer DNS canary tokens for DF_CANARY_DNS_ZONE (UDP)")
    canary_dns.add_argument("--bind", default=os.environ.get("DF_CANARY_DNS_BIND") or "0.0.0.0:53",
                            help="HOST:PORT or [V6]:PORT (default DF_CANARY_DNS_BIND, else 0.0.0.0:53)")
    canary_smtp = commands.add_parser("canary-smtp", help="Receive mail for email tokens under DF_CANARY_DNS_ZONE")
    canary_smtp.add_argument("--bind", default="0.0.0.0:2525", help="HOST:PORT or [V6]:PORT (default 0.0.0.0:2525)")
    commands.add_parser("worker", help="Deliver to destinations, run detections, packs, self-tests and the minute jobs"
                        ).add_argument("--once",action="store_true",help="One pass, the minute jobs included, then exit")
    commands.add_parser("intel-worker", help="Send to the threat-intelligence destinations"
                        ).add_argument("--once",action="store_true")
    commands.add_parser("fetch-worker", help="Fetch the payloads research sessions asked for, through the fetch egress"
                        ).add_argument("--once", action="store_true")
    by_hand = commands.add_parser("enrich", help="Country data and blocklists for a manager without internet").add_subparsers(
        dest="sub", required=True, metavar="ACTION")
    fetched = by_hand.add_parser("fetch", help="Download them into a folder, on any machine with internet; needs no --config")
    fetched.add_argument("folder", type=Path)
    fetched.add_argument("--geo", choices=("city", "country"), default="city", help="Location detail (default city)")
    loaded = by_hand.add_parser("load", help="Give the enrich worker the files `fetch` left in a folder")
    loaded.add_argument("folder", type=Path)
    commands.add_parser("enrich-worker", help="Keep open GeoIP/ASN data and feeds current and profile every source"
                        ).add_argument("--once", action="store_true")
    commands.add_parser("ai-worker", help="Write AI narratives and summaries; relay decoy replies (DF_AI_RELAY_LISTEN)"
                        ).add_argument("--once",action="store_true")
    commands.add_parser("cloud-worker", help="Poll the cloud connectors for uses of honey credentials"
                        ).add_argument("--once", action="store_true")
    search = commands.add_parser("verify", help="Look an event up at an Elasticsearch destination")
    for field in ("destination","sensor","event_id"):
        search.add_argument(field)
    user = commands.add_parser("user", help="Create an account with a site role (password from DF_NEW_PASSWORD or asked)")
    for field in ("username","site"):
        user.add_argument(field)
    user.add_argument("role",choices=["viewer","analyst","engineer","operator"])
    sensor_help = {"enroll": "Enrol a sensor and write its key to --out", "rotate": "Give a sensor a new key, written to --out",
                   "revoke": "Refuse a sensor's key", "reset": "Ask a sensor to reset to its desired revision",
                   "retire": "Retire a sensor", "rollback": "Put a sensor back on an earlier revision",
                   "status": "Show a sensor's state as JSON"}
    for name in ("enroll","rotate","revoke","reset","retire","rollback","status"):
        cmd = commands.add_parser(name, help=sensor_help[name])
        cmd.add_argument("name")
        if name == "enroll":
            cmd.add_argument("site")
            cmd.add_argument("--group",default="default")
        if name in ("rotate","enroll"):
            cmd.add_argument("--out", required=True,type=Path)
        if name == "rollback":
            cmd.add_argument("revision",type=int)
    manifest_help = {"validate": "Check a sensor manifest", "plan": "Show what applying a manifest would change",
                     "apply": "Request a manifest's revision for its sensor"}
    for name in ("validate","plan","apply"):
        commands.add_parser(name, help=manifest_help[name]).add_argument("file",type=Path)
    compare = commands.add_parser("compare-scenarios", help="Compare a manifest's coverage of attack scenarios")
    compare.add_argument("file", type=Path)
    compare.add_argument("scenarios", type=Path)
    replay = commands.add_parser("test-exceptions", help="Replay cases against a manifest's exceptions")
    replay.add_argument("file", type=Path)
    replay.add_argument("--cases", type=Path)
    for preview_cmd in (compare, replay):
        preview_cmd.add_argument("--json", action="store_true", help="Emit compact JSON (default: indented JSON)")
    usage_cmd = commands.add_parser("usage", help="Usage per client and month").add_subparsers(dest="sub", required=True,
                                                                                             metavar="ACTION")
    usage_export = usage_cmd.add_parser("export", help="Each client's usage per month, as CSV")
    usage_export.add_argument("--from", dest="first", required=True, metavar="YYYY-MM")
    usage_export.add_argument("--to", dest="last", required=True, metavar="YYYY-MM")
    usage_export.add_argument("--client", type=_slug)
    usage_export.add_argument("--out", type=Path)
    research_cmd = commands.add_parser("research", help="Research capture").add_subparsers(dest="research",
                                                                                          required=True)
    research_export = research_cmd.add_parser("export", help="Sign-ins and sessions decoys captured, as JSON lines or CSV")
    research_export.add_argument("--client", type=_slug)
    research_export.add_argument("--since", metavar="YYYY-MM-DD")
    research_export.add_argument("--format", choices=("jsonl", "csv"), default="jsonl")
    research_export.add_argument("--passwords", action="store_true",
                                 help="Include the decrypted cleartext passwords of research captures")
    research_export.add_argument("--out", type=Path)
    detections_cmd = commands.add_parser("detections", help="Custom detections as YAML files (docs/detections.md)")
    detections_sub = detections_cmd.add_subparsers(dest="sub", required=True)
    detections_sub.add_parser("validate", help="Check a folder of detections; needs no config (for CI)").add_argument(
        "directory", type=Path)
    detections_sync = detections_sub.add_parser("sync", help="Make the file-managed detections those of a folder")
    detections_sync.add_argument("directory", type=Path)
    detections_sync.add_argument("--prune", action="store_true", help="Remove file-managed detections with no file")
    detections_sub.add_parser("export", help="Write every detection to a folder").add_argument("directory", type=Path)
    report = commands.add_parser("report", help="Render one client's monthly report now, as a PDF file")
    report.add_argument("--client", required=True, type=_slug)
    report.add_argument("--month", required=True, metavar="YYYY-MM")
    report.add_argument("--out", type=Path, help="Default: <client>-<YYYY-MM>.pdf in the current directory")
    bridge = commands.add_parser("mcp-stdio", help="Bridge MCP over stdio to a manager's /mcp endpoint")
    bridge.add_argument("--url", required=True, help="The manager's address, such as https://df.example.com")
    bridge.add_argument("--token-file", required=True, type=Path, help="A file holding one API token")
    commands.add_parser("demo", help="Fill a fresh install with two demo clients whose hits raise every finding rule")
    token = commands.add_parser("issue-token", help="Write a new random token to --out and print its digest")
    token.add_argument("--out",required=True,type=Path)
    return parser


def _config(parser, given):
    """The config file, resolved: a missing file, a folder or invalid TOML is one line naming it (OPS-029)."""
    import tomllib
    try:
        path = given.resolve(strict=True)
        if not path.is_file():
            raise ValueError("not a file")
        tomllib.loads(path.read_text("utf-8"))
    except OSError as exc:
        parser.exit(2, f"error: cannot read config {given}: {exc.strerror or exc}\n")
    except ValueError as exc:  # TOMLDecodeError and UnicodeDecodeError are ValueErrors.
        parser.exit(2, f"error: cannot read config {given}: {exc}\n")
    return path


def _run(parser, args):
    if args.action == "init":
        from .bootstrap import init_layout
        result = init_layout(args.base, args.host, operator_password=not args.first_run, fetch=args.fetch,
                             ssh=args.ssh, capture=args.capture, public_url=args.public_url,
                             secure_cookies=args.secure_cookies)
        print(("Created" if result.created else "Already initialised")
              + ("" if args.first_run else f" · operator password in {result.operator_password_file}"))
        return
    if args.action == "mcp-stdio":  # A client of the manager: it needs no config and never loads Django.
        from .mcpstdio import main as bridge_main
        raise SystemExit(bridge_main(args.url, args.token_file))
    if args.action == "detections" and args.sub == "validate":  # For CI: no config, no database.
        return run_detections(args)
    if args.action == "enrich" and args.sub == "fetch":  # On any machine with internet: no config, no database.
        from .enrich import byhand
        rows = byhand.fetch(args.folder, geo=args.geo)
        for name, problem in rows:
            print(f"{name.removeprefix('feed:'):16} {problem or 'ok'}")
        print(f"Copy the whole folder {args.folder} to the manager's host, then: enrich load FOLDER")
        return
    if args.config is None:
        parser.error("--config is required")
    path = _config(parser, args.config)
    if args.action == "sensor":
        from .sensor import serve
        return serve(path)
    os.environ["DECEPTIONFIELD_CONFIG"] = str(path)
    os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"
    import django
    django.setup()
    from django.conf import settings as django_settings
    django_settings.AUDIT_LOG = args.action in SERVICES and os.environ.get("DF_AUDIT_LOG", "1") != "0"  # audit.py
    from django.core.management import call_command
    from django.db import transaction
    from .models import Sensor
    from .services import change, digest, enroll, parse_manifest, preview, revoke_credential
    if args.action in ("client", "sensors", "site", "grant", "org", "revoke-access"):
        return run_tenancy(args)
    if args.action == "migrate":
        call_command(args.action)
    elif args.action == "check":
        call_command(args.action)
        from .deploycheck import problems
        found = problems()
        for line in found:
            print(f"problem: {line}", file=sys.stderr)
        if found:
            raise SystemExit(1)
        print("Deployment check: no problems (migrations, destination profiles, files)")
    elif args.action == "mfa-reset":
        from django.contrib.auth import get_user_model
        from . import mfa
        from .tenancy import SystemActor
        user = get_user_model().objects.filter(username=args.username).first()
        if user is None:
            print(f"error: no account named {args.username}", file=sys.stderr)
            raise SystemExit(1)
        mfa.reset(SystemActor(f"cli:{getpass.getuser()}"), user)
        print(f"{args.username}: second factors cleared; the next sign-in sets a new one")
    elif args.action == "passwd":
        from django.contrib.auth import get_user_model
        from . import passwords
        user = get_user_model().objects.filter(username=args.username).first()
        if user is None:
            raise ValueError(f"no account named {args.username}")
        if not user.has_usable_password():
            raise ValueError(f"{args.username} signs in through the organization's identity provider and has no password here")
        ended = passwords.reset(f"cli:{getpass.getuser()}", user, _new_password())
        print(f"{args.username}: password changed, {ended} session{'' if ended == 1 else 's'} ended; "
              "the second factor is unchanged")
    elif args.action == "setup-code":
        from .firstrun import issue_code
        try:
            print(issue_code())
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
    elif args.action == "setup":
        from .bootstrap import setup
        result = setup(sample=args.sample, sensor_key_out=args.sensor_key_out, config_dir=path.parent, first_run=args.first_run)
        print(f"enrolled={result.enrolled} user_created={result.user_created} applied={result.applied}")
    elif args.action == "manager":
        from django.core.wsgi import get_wsgi_application
        from waitress import serve
        # The app decides which peers' X-Forwarded-For to believe (canaryhttp._source, config.trusted_proxies): waitress
        # must pass the header through instead of dropping it for want of a trusted_proxy of its own.
        from django.conf import settings
        if args.only != "all":
            settings.ROOT_URLCONF = f"deceptionfield.{args.only}_urls"
            settings.SERVES = "public" if args.only == "public" else "manager"
        serve(get_wsgi_application(), host=args.bind, port=args.port, max_request_body_size=524288,
              clear_untrusted_proxy_headers=False)
    elif args.action == "canary-smtp":
        run_canary_smtp(args)
    elif args.action == "canary-dns":
        run_canary_dns(args)
    elif args.action == "worker":
        from .export import worker
        worker(args.once)
        if args.once:  # One pass is the whole job: the minute jobs too, for cron and debugging (OPS-038).
            from django.utils import timezone

            from .export import minute
            minute(timezone.now())
            print("One pass done: deliveries, detections, packs, self-tests and the minute jobs")
    elif args.action == "fetch-worker":
        from .fetcher import worker
        worker(args.once)
    elif args.action == "enrich":
        from django.conf import settings
        from .enrich import byhand
        print(f"Loaded {', '.join(byhand.load(args.folder, settings.ENRICH_DIR))}. The enrich worker looks every source up "
              "again within a minute")
    elif args.action == "enrich-worker":
        from .enrich.worker import worker
        worker(args.once)
    elif args.action == "intel-worker":
        from .export import worker
        from .intelligence import dispatch
        worker(args.once, dispatch, service="intel-worker")
    elif args.action == "ai-worker":
        # Its own process: a provider may take a minute to answer, and the delivery worker's lease is 45 s.
        from django.utils import timezone

        from . import ai
        from .export import worker
        listen = os.environ.get("DF_AI_RELAY_LISTEN", "").strip()
        if listen and not args.once:  # Decoy replies for a manager with no route out (replyrelay.py).
            from . import replyrelay
            replyrelay.start(listen)
        worker(args.once, lambda: ai.tick(timezone.now()), service="ai-worker")
    elif args.action == "cloud-worker":
        from . import cloud
        cloud.worker(args.once)
    elif args.action == "demo":
        from .demo import seed
        try:
            raised = seed()
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
        print(f"Demo ready: {sum(raised.values())} findings of {len(raised)} rules for two demo clients. "
              "Sign in to the console to look around; archive the clients to put the demo away.")
    elif args.action == "usage":
        run_usage_export(args)
    elif args.action == "research":
        run_research_export(args)
    elif args.action == "report":
        run_report(args)
    elif args.action == "detections":
        run_detections(args)
    elif args.action == "verify":
        from .export import verify
        found=verify(args.destination,args.sensor,args.event_id)
        print("Found at destination" if found else "Search did not find this event")
        if not found:
            raise SystemExit(2)
    elif args.action == "user":
        password = os.environ.get("DF_NEW_PASSWORD") or getpass.getpass("New user password: ")
        if not password:
            parser.error("A password is required")
        from .bootstrap import create_user
        from .tenancy import SystemActor
        try:
            create_user(args.username,password,args.site,args.role,SystemActor(f"cli:{getpass.getuser()}"))
        except (PermissionError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
    elif args.action == "enroll-token":
        run_enroll_token(args)
    elif args.action in ("enroll","rotate","issue-token"):
        key_file=os.open(args.out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            with os.fdopen(key_file,"w",encoding="ascii") as f, transaction.atomic():
                if args.action == "enroll":
                    token = enroll(args.site,args.name,args.group)
                else:
                    token = secrets.token_urlsafe(32)
                    if args.action == "rotate":
                        sensor = Sensor.objects.select_for_update().get(pk=args.name)
                        sensor.credential = digest(token)
                        sensor.save(update_fields=["credential"])
                    else:
                        print("token_digest:",digest(token))
                f.write(token)
        except BaseException:
            # Created above with O_EXCL, so it is ours; no key is kept for a change that did not happen (OPS-152).
            os.unlink(args.out)
            raise
        print(f"Key written to {args.out}" if args.action != "issue-token" else f"Token written to {args.out}")
    elif args.action == "revoke":
        with transaction.atomic():
            revoke_credential(args.name)
        print(f"Revoked the key of sensor {args.name}")
    elif args.action=="legacy-import":
        from .maintenance import legacy_import
        print(json.dumps(legacy_import(args.copy,args.site,args.source_id)))
    elif args.action=="retention":
        from .maintenance import retain
        print(json.dumps(retain(args.site,args.days,args.execute,actor=f"cli:{getpass.getuser()}")))
    elif args.action=="stage":
        manifest=parse_manifest(args.file.read_text("utf-8"))
        with transaction.atomic():
            targets=list(Sensor.objects.select_for_update().filter(site_id=manifest["site"],group=args.group,retired=False).order_by("pk"))
            if not targets:
                parser.error("No active sensors in the selected site group")
            for target in targets:
                updated=change(target.pk,"apply",getpass.getuser(),manifest=dict(manifest,sensor=target.pk))
                print(target.pk,"requested revision",updated.desired_id)
    elif args.action=="quota":
        if args.max_observations<1:
            parser.error("Quota must be positive")
        from .tenancy import SystemActor, set_site_quota
        set_site_quota(SystemActor(f"cli:{getpass.getuser()}"),args.site,args.max_observations)
        print(f"Site {args.site}: at most {args.max_observations} retained observations")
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


# Long-running services keep their tracebacks: a crash there is a bug to see whole, and their logs carry it.
SERVICES = frozenset({"manager", "sensor", "worker", "intel-worker", "fetch-worker", "enrich-worker", "ai-worker",
                      "cloud-worker", "canary-dns", "canary-smtp", "mcp-stdio"})


def _expected():
    from django.core.exceptions import ImproperlyConfigured, ObjectDoesNotExist, ValidationError
    return ValueError, OSError, ObjectDoesNotExist, ValidationError, ImproperlyConfigured


def _message(exc):
    from django.core.exceptions import ObjectDoesNotExist, ValidationError
    if isinstance(exc, OSError) and exc.strerror:
        return f"{exc.strerror}: {exc.filename}" if exc.filename else exc.strerror
    if isinstance(exc, ObjectDoesNotExist):
        return f"no such {type(exc).__qualname__.split('.')[0].lower()}"
    if isinstance(exc, ValidationError):
        return "; ".join(exc.messages)
    return str(exc) or type(exc).__name__


def main(argv=None):
    """The command line. An expected failure (a bad value, a missing file or record) is one `error:` line and exit
    1, never a traceback (OPS-014/021/029/150/152); DF_DEBUG=1 shows the traceback."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.action in SERVICES or os.environ.get("DF_DEBUG"):
        return _run(parser, args)
    try:
        return _run(parser, args)
    except _expected() as exc:
        print(f"error: {_message(exc)}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()

