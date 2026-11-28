"""Root-owned Samba containment for a local commissioning network on Linux."""

import ctypes
from datetime import UTC, datetime
import hashlib
import importlib
import json
import os
from pathlib import Path
import resource
import secrets
import socket
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from uuid import uuid4

PACK = Path(__file__).resolve().parent
sys.path.insert(0, str(PACK))
spool = importlib.import_module("spool")
CLIENT = "10.254.202.1"
SERVER = "10.254.202.2"
CLOCK = time.CLOCK_BOOTTIME
RULES = f"""table inet df_smb {{
 chain input {{
  type filter hook input priority 0; policy drop;
  iifname "df-smb" ip saddr {CLIENT} ip daddr {SERVER} tcp dport 1445 ct direction original ct state {{ new, established }} accept
 }}
 chain output {{
  type filter hook output priority 0; policy drop;
  oifname "df-smb" ip saddr {SERVER} ip daddr {CLIENT} tcp sport 1445 ct direction reply ct state established accept
  counter drop
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; }}
}}"""
# A second filter lives across the veth in the trusted peer namespace. It
# keeps the service isolated during observation and withdrawal if its entire
# primary nftables table disappears.
PEER_RULES = f"""table inet df_smb_peer {{
 chain input {{
  type filter hook input priority 0; policy drop;
  iifname "df-client" ip saddr {SERVER} ip daddr {CLIENT} tcp sport 1445 ct direction reply ct state established accept
  counter drop
 }}
 chain output {{
  type filter hook output priority 0; policy drop;
  oifname "df-client" ip saddr {CLIENT} ip daddr {SERVER} tcp dport 1445 ct direction original ct state {{ new, established }} accept
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; }}
}}"""


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, timeout=5, capture_output=True, **kwargs
    ).stdout


def durable(path, value):
    temp = path.with_suffix(".new")
    with temp.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def heartbeat(message):
    dest = os.environ["NOTIFY_SOCKET"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(message.encode(), "\0" + dest[1:] if dest.startswith("@") else dest)


def pinned(path, limit=8192):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid
        or info.st_mode & 0o022
        or info.st_size > limit
    ):
        raise ValueError("Invalid operator input")
    return path.read_bytes()


def authorize(slot):
    data = pinned(slot / "policy.json")
    sig = pinned(slot / "policy.sig", 64)
    pub = pinned(slot / "issuer.pem", 2048)
    run(
        "openssl",
        "pkeyutl",
        "-verify",
        "-rawin",
        "-pubin",
        "-inkey",
        slot / "issuer.pem",
        "-sigfile",
        slot / "policy.sig",
        "-in",
        slot / "policy.json",
    )
    der = run(
        "openssl", "pkey", "-pubin", "-in", slot / "issuer.pem", "-outform", "DER"
    )
    if (
        len(sig) != 64
        or len(der) != 44
        or not der.startswith(bytes.fromhex("302a300506032b6570032100"))
    ):
        raise ValueError("Ed25519 public key and signature required")
    policy = json.loads(data)
    expected = {
        "profile",
        "slot",
        "generation",
        "expires",
        "sensor",
        "revision",
        "listener",
        "placement",
        "pack_sha256",
    }
    import re

    if (
        not expected <= set(policy) <= expected | {"ingress", "spool", "issued"}
        or policy["profile"] != "deceptionfield/smb-guard/1"
        or policy["slot"] != slot.name
    ):
        raise ValueError("Policy scope mismatch")
    for key in ("sensor", "listener", "placement"):
        if not isinstance(policy[key], str) or not re.fullmatch(
            r"[a-z][a-z0-9-]{0,62}", policy[key]
        ):
            raise ValueError("Invalid binding")
    if any(
        type(policy[k]) is not int or not 0 < policy[k] < 2**63
        for k in ("expires", "revision", "generation")
    ):
        raise ValueError("Invalid operating limit")
    remaining = policy["expires"] - time.time()
    if "issued" in policy:
        issued = policy["issued"]
        if (
            type(issued) is not int
            or not issued <= time.time() < policy["expires"]
            or not 0 < policy["expires"] - issued <= 7 * 86400
        ):
            raise ValueError("Signed validity must be at most seven days")
    elif not 0 < remaining <= 3600:
        raise ValueError("Legacy commissioning policy must expire within one hour")
    spool.sizing(policy.get("spool"))
    if policy["pack_sha256"] != hashlib.sha256(pinned(PACK / "SHA256SUMS")).hexdigest():
        raise ValueError("Wrong pack")
    subprocess.run(
        ["sha256sum", "--check", "--strict", "SHA256SUMS"],
        cwd=PACK,
        check=True,
        timeout=5,
        stdout=subprocess.DEVNULL,
    )
    return policy, time.clock_gettime(CLOCK) + remaining, (data, sig, pub)


def jail(root):
    os.chroot(root)
    os.chdir("/")
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    for cap in range(64):
        if (
            cap not in (0, 1, 3, 6, 7)
            and libc.prctl(24, cap, 0, 0, 0)
            and ctypes.get_errno() != 22
        ):
            raise OSError("capability drop failed")
    if libc.prctl(38, 1, 0, 0, 0):
        raise OSError("no_new_privs failed")


def samba(root, logs, passwd_fd):
    if os.getpid() != 1 or set(n for _, n in socket.if_nameindex()) != {"lo", "df-smb"}:
        raise RuntimeError("Separate PID/network namespaces required")
    run("mount", "--make-rprivate", "/")
    run("mount", "--bind", root, root)
    run("mount", "-o", "remount,bind,ro,nosuid,nodev", root)
    for name, size in (
        ("run", 8),
        ("var/log", 4),
        ("var/lib/samba", 16),
        ("var/cache/samba", 8),
        ("dev", 1),
        ("tmp", 4),
    ):
        run(
            "mount",
            "-t",
            "tmpfs",
            "-o",
            f"size={size}m,nodev,nosuid,noexec",
            "tmpfs",
            root / name,
        )
    for name in ("null", "zero", "urandom", "random"):
        target = root / "dev" / name
        target.touch()
        run("mount", "--bind", "/dev/" + name, target)
    for path in ("run/samba", "var/lib/samba/private", "var/log/samba"):
        (root / path).mkdir(parents=True, exist_ok=True, mode=0o700)
    run("mount", "--bind", logs, root / "var/log/samba")
    run("mount", "-t", "proc", "-o", "ro,nodev,nosuid,noexec", "proc", root / "proc")
    pw = os.read(passwd_fd, 256)
    os.close(passwd_fd)
    if len(pw) != 43:
        raise ValueError("Invalid commissioning credential")
    run(
        "/usr/bin/smbpasswd",
        "-s",
        "-a",
        "records",
        input=pw + b"\n" + pw + b"\n",
        preexec_fn=lambda: jail(root),
    )
    del pw
    jail(root)
    os.execv(
        "/usr/sbin/smbd",
        [
            "smbd",
            "--foreground",
            "--no-process-group",
            "--option=interfaces=" + SERVER,
            "--option=max log size=0",
        ],
    )


def guard(root, slot, incoming=None, expected_inputs=None):
    if (
        os.geteuid() != 0
        or socket.if_nameindex() != [(1, "lo")]
        or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")
    ):
        raise RuntimeError("A private empty operator network namespace is required")
    if (
        int(os.environ.get("WATCHDOG_PID", os.getpid())) != os.getpid()
        or not os.environ.get("WATCHDOG_USEC")
        or int(os.environ["WATCHDOG_USEC"]) > 6_000_000
    ):
        raise RuntimeError("A systemd watchdog of at most six seconds is required")
    cgroup = Path("/sys/fs/cgroup") / Path(
        "/proc/self/cgroup"
    ).read_text().strip().removeprefix("0::/")

    def limits():
        memory = int((cgroup / "memory.max").read_text())
        processes = int((cgroup / "pids.max").read_text())
        quota, period = map(int, (cgroup / "cpu.max").read_text().split())
        if (
            not 0 < memory <= 1024**3
            or not 0 < processes <= 128
            or not 0 < quota <= 2 * period
        ):
            raise ValueError("Dedicated bounded cgroup required")

    limits()
    if (
        slot.stat().st_uid
        or slot.stat().st_mode & 0o077
        or root == Path("/")
        or root.stat().st_uid
        or root.stat().st_mode & 0o022
    ):
        raise ValueError(
            "Expected protected root-owned commissioning slot and package root"
        )
    for name, source in (
        ("etc/samba/smb.conf", "smb.conf"),
        ("shares/records/records-register.txt", "records-register.txt"),
    ):
        if pinned(root / name) != pinned(PACK / source):
            raise ValueError("Provisioned pack bytes differ")
    import fcntl

    lock = (slot / "guard.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    policy, deadline, inputs = authorize(slot)
    if (incoming is not None) != ("ingress" in policy) or (
        incoming is not None and expected_inputs != inputs
    ):
        raise ValueError("Ingress identity or policy changed before authorization")
    old = slot / "generation.json"
    if old.exists() and json.loads(pinned(old)) >= policy["generation"]:
        raise ValueError("Generation already spent")
    if (slot / "STOP").exists() or (slot.parent / "STOP").exists():
        raise ValueError("Operator stop is present")
    db, capacity = spool.connect(slot, spool.sizing(policy.get("spool")))
    try:
        with spool.mounted(slot, capacity, activate=True) as raw:
            # Replay unsealed source tails before exposing a new generation.
            spool.finish(db, raw, capacity)
            if spool.status(db)["pending"] >= capacity["max_pending"]:
                raise spool.Full("pending_capacity")
            if shutil.disk_usage(raw).free < max(
                spool.MIB, capacity["raw_mib"] * spool.MIB // 20
            ):
                raise spool.Full("raw_capacity")
            durable(old, policy["generation"])
            segment = uuid4()
            logs = spool.segment(db, raw, segment, policy)
            operate(
                root,
                slot,
                incoming,
                policy,
                deadline,
                inputs,
                limits,
                db,
                capacity,
                raw,
                segment,
                logs,
            )
    finally:
        db.close()


def operate(
    root,
    slot,
    incoming,
    policy,
    deadline,
    inputs,
    limits,
    db,
    capacity,
    raw,
    segment,
    logs,
):
    row = (
        str(segment),
        policy["sensor"],
        policy["revision"],
        policy["listener"],
        policy["placement"],
    )
    holder = daemon = relay = None
    reason = "guard_unavailable"
    try:
        holder = subprocess.Popen(
            ["unshare", "--net", "--", "sleep", "infinity"], close_fds=True
        )
        for _ in range(100):
            if os.readlink(f"/proc/{holder.pid}/ns/net") != os.readlink(
                "/proc/self/ns/net"
            ):
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("Pack net namespace unavailable")
        net = ["nsenter", "--target", str(holder.pid), "--net", "--"]
        run("nft", "-f", "-", input=PEER_RULES.encode())
        peer_expected = run("nft", "-s", "list", "ruleset")
        run(*net, "nft", "-f", "-", input=RULES.encode())
        expected = run(*net, "nft", "-s", "list", "ruleset")
        run(
            "ip",
            "link",
            "add",
            "df-client",
            "type",
            "veth",
            "peer",
            "name",
            "df-smb",
            "netns",
            str(holder.pid),
        )
        run("ip", "addr", "add", CLIENT + "/30", "dev", "df-client")
        run("ip", "link", "set", "df-client", "up")
        run(*net, "ip", "addr", "add", SERVER + "/30", "dev", "df-smb")
        run(*net, "ip", "link", "set", "df-smb", "up")
        password = secrets.token_urlsafe(32)
        cred = slot / "client.auth"
        cred.write_text("username = records\npassword = " + password + "\n")
        cred.chmod(0o600)
        readfd, writefd = os.pipe()
        try:
            os.write(writefd, password.encode())
            daemon = subprocess.Popen(
                [
                    *net,
                    "unshare",
                    "--mount",
                    "--ipc",
                    "--pid",
                    "--fork",
                    "--kill-child",
                    "--mount-proc",
                    "--",
                    sys.executable,
                    "-I",
                    __file__,
                    "samba",
                    str(root),
                    str(logs),
                    str(readfd),
                ],
                pass_fds=(readfd,),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=sys.stderr,
            )
        finally:
            os.close(readfd)
            os.close(writefd)
        del password
        durable(
            slot / "runtime.json",
            dict(holder=holder.pid, guard=os.getpid(), segment=str(segment)),
        )
        for _ in range(100):
            if daemon.poll() is not None:
                raise RuntimeError("Samba exited during startup")
            with socket.socket() as probe:
                probe.settimeout(0.1)
                if probe.connect_ex((SERVER, 1445)) == 0:
                    break
            time.sleep(0.04)
        else:
            raise RuntimeError("Samba did not listen")
        if incoming is not None:
            from ingress import Relay

            def persist_sessions(sessions, denied):
                # This callback runs on the relay thread, separately from tail ingestion.
                writer, _ = spool.connect(slot)
                try:
                    with writer:
                        writer.execute(
                            "INSERT OR REPLACE INTO sessions VALUES(?,?,?)",
                            (
                                str(segment),
                                sessions[-1]["serial"],
                                json.dumps(sessions[-1]),
                            ),
                        )
                finally:
                    writer.close()
                durable(
                    slot / ("ingress-" + str(segment) + ".json"),
                    dict(
                        segment=str(segment),
                        revision=policy["revision"],
                        source=policy["ingress"]["source"],
                        denied=denied,
                        sessions=sessions,
                    ),
                )

            relay = Relay(incoming, policy["ingress"], (SERVER, 1445), persist_sessions)
            relay.start()
            if not relay.ready.wait(1) or relay.error:
                raise RuntimeError("Approved private ingress unavailable")
        heartbeat("READY=1\nWATCHDOG=1")
        while True:
            if holder.poll() is not None or daemon.poll() is not None:
                reason = "runtime_lost"
                break
            if relay is not None and not relay.is_alive():
                reason = "ingress_unavailable"
                break
            limits()
            if (slot / "STOP").exists() or (slot.parent / "STOP").exists():
                reason = "operator_stop"
                break
            if (
                time.clock_gettime(CLOCK) >= deadline
                or time.time() >= policy["expires"]
            ):
                reason = "policy_expired"
                break
            if inputs != (
                pinned(slot / "policy.json"),
                pinned(slot / "policy.sig", 64),
                pinned(slot / "issuer.pem", 2048),
            ):
                reason = "policy_changed"
                break
            if (
                expected != run(*net, "nft", "-s", "list", "ruleset")
                or peer_expected != run("nft", "-s", "list", "ruleset")
                or {name for _, name in socket.if_nameindex()} != {"lo", "df-client"}
                or {
                    i["ifname"]
                    for i in json.loads(run(*net, "ip", "-j", "link", "show"))
                }
                != {"lo", "df-smb"}
            ):
                reason = "firewall_changed"
                break
            # Preserve the latest bounded evidence outside the daemon before watchdog notification.
            try:
                spool.ingest(db, logs, row, capacity)
            except spool.Full as exc:
                reason = str(exc)
                break
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode != sqlite3.SQLITE_FULL:
                    raise
                reason = "database_capacity"
                break
            heartbeat("WATCHDOG=1")
            time.sleep(0.3)
    finally:
        if relay is not None:
            relay.stopping.set()
        # Notify connected peers through the still-live private link where the
        # kernel supports SOCK_DESTROY. Removing the only link is unconditional.
        if holder is not None and holder.poll() is None:
            subprocess.run(
                [
                    "nsenter",
                    "-t",
                    str(holder.pid),
                    "-n",
                    "ss",
                    "-K",
                    "state",
                    "established",
                    "sport",
                    "=",
                    ":1445",
                ],
                capture_output=True,
                timeout=2,
            )
        subprocess.run(
            ["ip", "link", "del", "df-client"], capture_output=True, timeout=2
        )
        if daemon is not None:
            daemon.kill()
            daemon.wait(timeout=3)
            daemon.stdin.close()
        if holder is not None:
            holder.kill()
            holder.wait(timeout=3)
        if relay is not None:
            relay.close()
        (slot / "client.auth").unlink(missing_ok=True)
        try:
            try:
                spool.finish(db, raw, capacity)
            except spool.Full as exc:
                reason = str(exc)
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode != sqlite3.SQLITE_FULL:
                    raise
                reason = "database_capacity"
        finally:
            durable(
                slot / "stop.json",
                dict(
                    reason=reason,
                    segment=str(segment),
                    time=datetime.now(UTC).isoformat(),
                ),
            )


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "samba":
        samba(Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]))
    elif sys.argv[1] in ("guard", "ingress") and len(sys.argv) == 4:
        root = Path(sys.argv[2]).resolve(strict=True)
        slot = Path(sys.argv[3]).resolve(strict=True)
        if sys.argv[1] == "ingress":
            # Bind inside the dedicated site namespace before leaving it. No
            # socket listens until both policy and private firewalls are verified.
            sys.path.insert(0, str(PACK))
            from ingress import bind

            policy, _, inputs = authorize(slot)
            with bind(policy["ingress"]) as listener:
                os.unshare(os.CLONE_NEWNET)
                guard(root, slot, listener, inputs)
        else:
            guard(root, slot)
    else:
        raise SystemExit("Expected guard|ingress ROOTFS SLOT")
