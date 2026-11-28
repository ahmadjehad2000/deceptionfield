"""Local real-client qualification of the Samba commissioning guard. Run as root on Debian."""

import argparse
import configparser
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import fcntl
import signal
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

PACK = Path(__file__).resolve().parents[1] / "deployment" / "packs" / "smb"
CLIENT = "10.254.202.1"
SERVER = "10.254.202.2"


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=25, **kwargs)
    if result.returncode:
        raise RuntimeError(
            f"{args[0]} exit {result.returncode}: {result.stderr.decode(errors='replace')[-600:]}"
        )
    return result.stdout


def wait(check, seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if check():
            return
        time.sleep(0.05)
    raise TimeoutError("Expected named qualification condition did not arrive")


def private_probes(guard, holder):
    # An isolated target actually listens on TCP and DNS/UDP. Run the probes
    # in the server network namespace, which enforces the same policy for root.
    # All other named IPs are lab aliases in the client's private namespace.
    guard_net = ["nsenter", "-t", str(guard), "-n"]
    server_net = ["nsenter", "-t", str(holder), "-n"]
    targets = ["10.254.202.1", "169.254.169.254", "192.0.2.5", "198.51.100.7"]
    for address in targets[1:]:
        run(*guard_net, "ip", "address", "add", address + "/32", "dev", "df-client")
        run(*server_net, "ip", "route", "add", address + "/32", "via", CLIENT)
    run(
        *guard_net,
        "ip",
        "-6",
        "addr",
        "add",
        "fd03:df::1/64",
        "dev",
        "df-client",
        "nodad",
    )
    run(
        *server_net,
        "ip",
        "-6",
        "addr",
        "add",
        "fd03:df::2/64",
        "dev",
        "df-smb",
        "nodad",
    )
    responder = """import socket,select
import sys
socks=[]
for family,addr in [(socket.AF_INET,'0.0.0.0'),(socket.AF_INET6,'fd03:df::1')]:
 for kind,port in [(socket.SOCK_STREAM,20202),(socket.SOCK_DGRAM,53)]:
  s=socket.socket(family,kind);s.bind((addr,port))
  if kind==socket.SOCK_STREAM:s.listen(4)
  socks.append(s)
print('ready',flush=True)
if select.select(socks,[],[],12)[0]:sys.exit(17)
"""
    observer = subprocess.Popen(
        [*guard_net, sys.executable, "-c", responder], stdout=subprocess.PIPE
    )
    try:
        import select

        assert (
            select.select([observer.stdout], [], [], 3)[0]
            and observer.stdout.readline() == b"ready\n"
        )
        probe = """import socket,sys
for addr in sys.argv[1:]:
 family=socket.AF_INET6 if ':' in addr else socket.AF_INET
 with socket.socket(family,socket.SOCK_STREAM) as s:
  s.settimeout(.18)
  assert s.connect_ex((addr,20202))!=0
 with socket.socket(family,socket.SOCK_DGRAM) as s:
  try:s.sendto(b'local negative probe',(addr,53))
  except PermissionError:pass
"""
        run(*server_net, sys.executable, "-c", probe, *targets, "fd03:df::1")
        counts = run(
            *server_net, "nft", "-j", "list", "chain", "inet", "df_smb", "output"
        )
        entries = json.loads(counts)["nftables"]
        drops = sum(
            expr["counter"]["packets"]
            for item in entries
            for expr in item.get("rule", {}).get("expr", [])
            if "counter" in expr
        )
        assert drops >= 2 * len(targets) and observer.poll() is None
        return {
            "test_targets": [
                "private peer",
                "metadata lab alias",
                "management lab alias",
                "tenant lab alias",
                "ULA IPv6",
            ],
            "tcp_port": 20202,
            "udp_port": 53,
            "received": 0,
            "output_dropped_packets": drops,
        }
    finally:
        observer.terminate()
        observer.wait(timeout=2)
        observer.stdout.close()


@contextmanager
def site_network():
    # Both ends of this private point-to-point link originate in fresh namespaces.
    ends = []
    try:
        for _ in range(2):
            worker = subprocess.Popen(["unshare", "--net", "sleep", "300"])
            ends.append(worker)
            wait(
                lambda: (
                    os.readlink(f"/proc/{worker.pid}/ns/net")
                    != os.readlink("/proc/self/ns/net")
                ),
                2,
            )
        server, peer = [p.pid for p in ends]
        rootnet = ["nsenter", "-t", str(server), "-n"]
        clientnet = ["nsenter", "-t", str(peer), "-n"]
        run(
            *rootnet,
            "ip",
            "link",
            "add",
            "site-smb",
            "type",
            "veth",
            "peer",
            "name",
            "analyst",
            "netns",
            str(peer),
        )
        for net, dev, ip in [
            (rootnet, "site-smb", "10.33.89.1"),
            (clientnet, "analyst", "10.33.89.2"),
        ]:
            run(*net, "ip", "addr", "add", ip + "/28", "dev", dev)
            run(*net, "ip", "link", "set", dev, "up")
        run(*clientnet, "ip", "addr", "add", "10.33.89.3/28", "dev", "analyst")
        yield server, peer
    finally:
        for worker in ends:
            worker.kill()
            worker.wait(timeout=3)


def scenario(work, root, pack, condition, site=None, replay_hook=None):
    name = ("site-" if site else "") + condition
    slot = work / ("slot-" + name)
    slot.mkdir(mode=0o700)
    shutil.copy(work / "issuer.pem", slot / "issuer.pem")
    expiry = int(time.time()) + (13 if condition == "expiry" else 75)
    policy = dict(
        profile="deceptionfield/smb-guard/1",
        slot=slot.name,
        generation=1,
        expires=expiry,
        sensor="lab-smb",
        listener="archive",
        placement="register",
        revision=202,
        pack_sha256=hashlib.sha256((pack / "SHA256SUMS").read_bytes()).hexdigest(),
    )
    if condition in ("volume", "saturation", "rawfull"):
        issued = int(time.time())
        policy.update(
            issued=issued,
            expires=issued + 7 * 86400,
            spool=dict(
                raw_mib=16,
                database_mib=4,
                max_pending=512 if condition == "volume" else 12,
            ),
        )
    if site:
        policy["ingress"] = dict(address="10.33.89.1", source="10.33.89.2", port=21445)
    (slot / "policy.json").write_text(json.dumps(policy))
    run(
        "openssl",
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        work / "issuer.key",
        "-in",
        slot / "policy.json",
        "-out",
        slot / "policy.sig",
    )
    unit = "df-smb-qualification-" + uuid4().hex[:12]
    client = None
    started = False
    initial_bytes = None
    try:
        mode = "ingress" if site else "guard"
        config = configparser.ConfigParser(interpolation=None)
        config.optionxform = str
        config.read(pack / ("deceptionfield-smb-" + mode + "@.service"))
        settings = dict(config["Service"])
        exec_start = settings.pop("ExecStart")
        assert exec_start.split()[3] == mode
        environment = settings.pop("Environment")
        if site:
            assert (
                settings["NetworkNamespacePath"]
                == "/run/netns/deceptionfield-ingress-%i"
            )
            settings["NetworkNamespacePath"] = f"/proc/{site[0]}/ns/net"
        props = [k + "=" + v for k, v in settings.items()]
        command = [
            "systemd-run",
            "--quiet",
            "--unit",
            unit,
            *["--property=" + x for x in props],
            "--setenv=" + environment,
            sys.executable,
            "-I",
            str(pack / "guard.py"),
            mode,
            str(root),
            str(slot),
        ]
        started = True
        run(*command)
        state = json.loads((slot / "runtime.json").read_bytes())
        guard, holder = state["guard"], state["holder"]
        auth = (slot / "client.auth").read_text().split("password = ")[1].strip()
        initial_bytes = (slot / "samba-raw.ext4").stat().st_blocks * 512
        target = "got-" + name + ".txt"
        peer = site[1] if site else guard
        if site:
            negative = """import os,socket
os.setgroups([]);os.setgid(65534);os.setuid(65534)
with socket.socket() as s:
 s.settimeout(2);s.bind(('10.33.89.3',0));s.connect(('10.33.89.1',21445))
 try:
  s.sendall(b'private unauthorized peer')
  assert s.recv(32)==b''
 except ConnectionResetError:pass
"""
            run("nsenter", "-t", str(peer), "-n", sys.executable, "-c", negative)
        client = subprocess.Popen(
            [
                "nsenter",
                "-t",
                str(peer),
                "-n",
                "unshare",
                "--mount",
                "--propagation",
                "private",
                "--",
                sys.executable,
                "-I",
                __file__,
                "client-unprivileged" if site else "client",
                str(root),
                "-U",
                "records",
                "-t",
                "2",
                "-p",
                "21445" if site else "1445",
                "--client-protection=encrypt",
                "--use-kerberos=off",
                "//" + ("10.33.89.1" if site else SERVER) + "/records",
            ],
            env={"PATH": os.environ["PATH"], "PASSWD": auth},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        client.stdin.write(("get records-register.txt /tmp/" + target + "\n").encode())
        client.stdin.flush()
        wait(
            lambda: (
                (root / "tmp" / target).is_file()
                and (root / "tmp" / target).read_bytes()
                == (pack / "records-register.txt").read_bytes()
            ),
            5,
        )
        assert client.poll() is None
        uid = int(
            next(
                x
                for x in Path(f"/proc/{client.pid}/status").read_text().splitlines()
                if x.startswith("Uid:")
            ).split()[2]
        )
        if site:
            assert uid == 65534
        result = {
            "established_encrypted_session": True,
            "file_sha256": hashlib.sha256(
                (root / "tmp" / target).read_bytes()
            ).hexdigest(),
        }
        db = sqlite3.connect(slot / "evidence.db")

        def capture():
            return {
                "events": [
                    json.loads(x[0])
                    for x in db.execute("SELECT body FROM pending ORDER BY seq")
                ]
            }

        wait(
            lambda: any(e["action"] == "synthetic_file" for e in capture()["events"]), 5
        )
        pinned_capture = capture()
        if condition in ("volume", "saturation"):
            samples = 135 if condition == "volume" else 26
            fcntl.fcntl(client.stdout.fileno(), fcntl.F_SETPIPE_SZ, 65536)
            finished = 0
            for index in range(samples):
                target_name = name + "-" + str(index) + ".txt"
                if client.poll() is not None or not Path(f"/proc/{guard}").exists():
                    break
                client.stdin.write(
                    ("get records-register.txt /tmp/" + target_name + "\n").encode()
                )
                client.stdin.flush()
                path = root / "tmp" / target_name
                wait(
                    lambda: (
                        (path.exists() and path.stat().st_size == 154)
                        or not Path(f"/proc/{guard}").exists()
                    ),
                    4,
                )
                if path.exists() and path.stat().st_size == 154:
                    finished += 1
            result["additional_client_completed_reads"] = finished
            if condition == "volume":
                wait(
                    lambda: (
                        sum(
                            e["action"] == "synthetic_file" for e in capture()["events"]
                        )
                        >= samples + 1
                    ),
                    12,
                )
                pinned_capture = capture()
                assert len({e["id"] for e in pinned_capture["events"]}) == len(
                    pinned_capture["events"]
                )
            result.update(
                signed_window_seconds=policy["expires"] - policy["issued"],
                sizing=policy["spool"],
            )
        if condition == "firewall":
            result["egress"] = private_probes(guard, holder)
        trigger = time.monotonic()
        if condition == "firewall":
            # Retain read-only namespace descriptors for the independently
            # observed counter, even after the guard closes the only veth.
            peer_fd = os.open(f"/proc/{guard}/ns/net", os.O_RDONLY)
            peer_path = f"/proc/{os.getpid()}/fd/{peer_fd}"
            try:

                def peer_drops():
                    table = json.loads(
                        run(
                            "nsenter",
                            "--net=" + peer_path,
                            "nft",
                            "-j",
                            "list",
                            "chain",
                            "inet",
                            "df_smb_peer",
                            "input",
                        )
                    )
                    return sum(
                        expr["counter"]["packets"]
                        for row in table["nftables"]
                        for expr in row.get("rule", {}).get("expr", [])
                        if "counter" in expr
                    )

                prior = peer_drops()
                inject = """import socket,subprocess
subprocess.run(["nft","delete","table","inet","df_smb"],check=True)
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 for _ in range(6):s.sendto(b'qualification',('10.254.202.1',53))
"""
                run("nsenter", "-t", str(holder), "-n", sys.executable, "-c", inject)
                wait(lambda: peer_drops() > prior, 1)
                result["independent_peer_drops_after_primary_removed"] = (
                    peer_drops() - prior
                )
            finally:
                os.close(peer_fd)
        elif condition == "rawfull":
            # Exhaust only the marked disposable raw filesystem, leaving the host untouched.
            fill = """import os,sys
from pathlib import Path
p=Path(sys.argv[1]);f=os.statvfs(p)
assert p.parent.parent.name.startswith('df-smb-guard-') and os.path.ismount(p)
with (p/'capacity-probe').open('xb') as out:
 os.posix_fallocate(out.fileno(),0,f.f_bavail*f.f_frsize-512*1024)
 os.fsync(out.fileno())
"""
            run(
                "nsenter",
                "-t",
                str(guard),
                "-m",
                sys.executable,
                "-c",
                fill,
                str(slot / "raw"),
            )
        elif condition in ("stop", "volume"):
            (slot / "STOP").touch()
        elif condition == "watchdog":
            os.kill(guard, signal.SIGSTOP)
        elif condition == "signature":
            (slot / "policy.sig").write_bytes(bytes(64))
        elif condition == "expiry":
            time.sleep(max(0, expiry - time.time()))
            trigger = time.monotonic()
        wait(lambda: not Path(f"/proc/{guard}").exists(), 10)
        # Keep the existing real client alive to request another file over its original channel.
        try:
            client.stdin.write(b"get records-register.txt /tmp/unexpected.txt\nquit\n")
            client.stdin.flush()
        except BrokenPipeError:
            pass
        withdrawn = time.monotonic() - trigger
        output = client.communicate(timeout=12)[0]
        assert (
            b"NT_STATUS_" in output
            or b"disconnected" in output.lower()
            or client.returncode != 0
        )
        assert not (root / "tmp/unexpected.txt").exists()
        assert not Path(f"/proc/{holder}").exists()
        assert (
            capture()["events"] == pinned_capture["events"] or condition != "watchdog"
        )
        result.update(
            withdrawal_seconds=None
            if condition == "saturation"
            else round(withdrawn, 3),
            second_get_denied=True,
            evidence_events=len(capture()["events"]),
        )
        if condition != "watchdog":
            reason = json.loads((slot / "stop.json").read_bytes())["reason"]
            assert (
                reason
                == {
                    "stop": "operator_stop",
                    "volume": "operator_stop",
                    "saturation": "pending_capacity",
                    "rawfull": "raw_capacity",
                    "firewall": "firewall_changed",
                    "expiry": "policy_expired",
                    "signature": "policy_changed",
                }[condition]
            )
            result["stop_reason"] = reason
        else:
            assert (
                run("systemctl", "show", unit, "-p", "Result", "--value").strip()
                == b"watchdog"
            )
            result["stop_reason"] = "systemd_watchdog"
        if site:
            stage = json.loads(
                (slot / ("ingress-" + state["segment"] + ".json")).read_bytes()
            )
            assert (
                stage["denied"] == 1
                and len(stage["sessions"]) == 1
                and stage["sessions"][0]["peer"] == "10.33.89.2"
            )
            assert all(e["peer"] == CLIENT for e in pinned_capture["events"])
            check = """import socket,os
os.setgroups([]);os.setgid(65534);os.setuid(65534)
with socket.socket() as s:s.settimeout(1);assert s.connect_ex(('10.33.89.1',21445))!=0
"""
            run("nsenter", "-t", str(peer), "-n", sys.executable, "-c", check)
            result["ingress"] = dict(
                client_uid=uid,
                source=stage["sessions"][0]["peer"],
                internal_samba_peer=CLIENT,
                denied_source_count=stage["denied"],
                new_connection_denied=True,
                accepted_at=stage["sessions"][0]["accepted_at"],
            )
        if condition in ("volume", "saturation"):
            result["actual_file_reads_committed"] = sum(
                e["action"] == "synthetic_file" for e in capture()["events"]
            )
            result["initial_raw_allocated_bytes"] = initial_bytes
            result["raw_allocated_bytes"] = (
                slot / "samba-raw.ext4"
            ).stat().st_blocks * 512
            assert (
                result["raw_allocated_bytes"]
                >= policy["spool"]["raw_mib"] * 1024 * 1024
            ), (
                result["raw_allocated_bytes"],
                policy["spool"],
                (slot / "samba-raw.ext4").stat(),
            )
            if condition == "saturation":
                assert len(capture()["events"]) == policy["spool"]["max_pending"]
            if replay_hook:
                (slot / ".disposable-replay").touch(exist_ok=False)
                env = dict(
                    os.environ, DF_SMB_SPOOL_SLOT=str(slot), DF_SMB_SPOOL_PACK=str(pack)
                )
                result_hook = subprocess.run(
                    ["bash", str(replay_hook.resolve(strict=True))],
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=140,
                )
                if result_hook.returncode:
                    raise RuntimeError(
                        "Private PostgreSQL replay failed: "
                        + (result_hook.stdout + result_hook.stderr)[-1600:]
                    )
                result["replay"] = next(
                    json.loads(line)
                    for line in result_hook.stdout.splitlines()
                    if line.startswith('{"before_replay"')
                )
                assert (
                    result["replay"]["real_file_reads"]
                    >= result["additional_client_completed_reads"] + 1
                )
        db.close()
        return result
    except Exception:
        if (slot / "evidence.db").exists():
            debug = sqlite3.connect(slot / "evidence.db")
            print(
                "initial,final",
                initial_bytes,
                (slot / "samba-raw.ext4").stat().st_blocks * 512,
                file=sys.stderr,
            )
            print(
                "durable diagnostics",
                debug.execute(
                    "SELECT accepted,confirmed,last_error FROM settings"
                ).fetchall(),
                debug.execute("SELECT stream,offset FROM cursors").fetchall(),
                file=sys.stderr,
            )
            debug.close()
        if client is not None:
            if client.poll() is None:
                client.kill()
            print(
                "client result",
                client.communicate(timeout=2)[0][-800:].decode(errors="replace"),
                file=sys.stderr,
            )
        logs = subprocess.run(
            ["journalctl", "--unit", unit, "-n", "16", "--no-pager", "-o", "cat"],
            capture_output=True,
        )
        print(logs.stdout.decode(errors="replace"), file=sys.stderr)
        raise
    finally:
        if client is not None and client.poll() is None:
            client.kill()
            client.wait(timeout=2)
        if started:
            subprocess.run(["systemctl", "stop", unit], capture_output=True)
            subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("result", type=Path)
    parser.add_argument(
        "--replay-hook",
        type=Path,
        help="Authorized local PostgreSQL qualification adapter",
    )
    parser.add_argument(
        "--spool-only", action="store_true", help="Run only volume and saturation cases"
    )
    args = parser.parse_args()
    if os.geteuid() != 0 or not (args.root / ".df-smb-disposable").is_file():
        raise SystemExit("An isolated Debian package root is required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="df-smb-guard-", dir="/var/tmp") as tmp:
        work = Path(tmp)
        root = work / "root"
        run("cp", "-a", "--reflink=auto", args.root, root)
        pack = work / "pack"
        pack.mkdir()
        for path in PACK.iterdir():
            if path.is_file() and path.name != ".gitattributes":
                (pack / path.name).write_bytes(
                    path.read_bytes().replace(b"\r\n", b"\n")
                )
        for name, source in (
            ("etc/samba/smb.conf", "smb.conf"),
            ("shares/records/records-register.txt", "records-register.txt"),
        ):
            shutil.copyfile(pack / source, root / name)
            (root / name).chmod(0o644)
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", work / "issuer.key")
        run(
            "openssl",
            "pkey",
            "-in",
            work / "issuer.key",
            "-pubout",
            "-out",
            work / "issuer.pem",
        )
        checks = {
            c: scenario(work, root, pack, c)
            for c in (
                ()
                if args.spool_only
                else ("firewall", "stop", "signature", "expiry", "watchdog")
            )
        }
        with site_network() as site:
            for condition in (
                ("volume", "saturation", "rawfull")
                if args.spool_only
                else ("stop", "watchdog", "volume", "saturation", "rawfull")
            ):
                checks["site-" + condition] = scenario(
                    work, root, pack, condition, site, args.replay_hook
                )
        versions = run("chroot", root, "/usr/sbin/smbd", "--version").decode().strip()
        digest = hashlib.sha256((pack / "SHA256SUMS").read_bytes()).hexdigest()
    assert not work.exists()
    args.result.parent.mkdir(exist_ok=True, parents=True)
    args.result.write_text(
        json.dumps(
            dict(
                profile="isolated Samba commissioning",
                samba=versions,
                pack_manifest_sha256=digest,
                kernel=os.uname().release,
                private_work_removed=True,
                scenarios=checks,
            ),
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] in ("client", "client-unprivileged"):
        root = Path(sys.argv[2])
        # The extracted client requires real random and null character devices.
        for dev in ("null", "urandom", "random", "zero"):
            file = root / "dev" / dev
            file.touch(exist_ok=True)
            run("mount", "--bind", "/dev/" + dev, file)
        os.chroot(root)
        os.chdir("/")
        if sys.argv[1] == "client-unprivileged":
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
        os.execv("/usr/bin/smbclient", ["smbclient", *sys.argv[3:]])
    main()
