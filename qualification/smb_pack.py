"""Run as root on Linux, against a disposable extracted Debian Samba root.

The parent enters empty network, mount and PID namespaces before starting Samba.
No Samba service is ever started in the caller's network namespace.
"""
import argparse
import ctypes
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import socket
import subprocess
import sys
import time
from uuid import uuid4


PACK = Path(__file__).resolve().parents[1] / "deployment" / "packs" / "smb"


def checked(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=20, **kwargs)


def jailed(root):
    os.chroot(root)
    os.chdir("/")
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (25, 25))
    libc = ctypes.CDLL(None, use_errno=True)
    # CAP_CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID. Drop all others on exec.
    for cap in range(64):
        if cap not in (0, 1, 3, 6, 7) and libc.prctl(24, cap, 0, 0, 0) < 0 and ctypes.get_errno() != 22:
            raise OSError("Capability bounding failed")
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("Unable to set no_new_privs")


def run_isolated(root, options):
    parent_net = options.parent_net
    if os.readlink("/proc/self/ns/net") == parent_net or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("Isolated loopback namespace required")
    checked("mount", "--make-rprivate", "/")
    checked("ip", "link", "set", "lo", "up")
    checked("mount", "--bind", root, root)
    checked("mount", "-o", "remount,bind,ro,nodev,nosuid", root)
    for relative, size in (("run", "8m"), ("var/log", "4m"), ("var/lib/samba", "16m"),
                           ("var/cache/samba", "8m"), ("dev", "1m"), ("tmp", "4m")):
        checked("mount", "-t", "tmpfs", "-o", f"size={size},nosuid,nodev,noexec", "tmpfs", root / relative)
    for name in ("null", "zero", "urandom", "random"):
        target = root / "dev" / name
        target.touch()
        checked("mount", "--bind", "/dev/" + name, target)
    checked("mount", "-t", "proc", "-o", "ro,nosuid,nodev,noexec", "proc", root / "proc")
    for relative in ("run/samba", "var/log/samba", "var/cache/samba", "var/lib/samba/private"):
        (root / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
    def command(binary, *args, **kwargs):
        return checked(binary, *args, preexec_fn=lambda: jailed(root), capture_output=True, **kwargs)

    password = secrets.token_urlsafe(32)
    command("/usr/bin/smbpasswd", "-s", "-a", "records", input=(password + "\n" + password + "\n").encode())
    for filename, value in (("good", password), ("bad", secrets.token_urlsafe(32))):
        dest = root / "run" / filename
        dest.write_text("username = records\npassword = " + value + "\n", encoding="ascii")
        dest.chmod(0o600)
    daemon = subprocess.Popen(["/usr/sbin/smbd", "--foreground", "--no-process-group"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True, preexec_fn=lambda: jailed(root))
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                # There have been no client requests at this point. Keep only startup diagnostics.
                startup = (root / "var/log/samba/server.log").read_text(errors="replace")[-1800:]
                raise RuntimeError("Samba failed to start: " + startup)
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", 1445)) == 0:
                    break
            time.sleep(.05)
        else:
            raise RuntimeError("Samba did not listen")
        flags = ("-p", "1445", "--use-kerberos=off", "--client-protection=encrypt")
        def smb(*args, auth="good"):
            return command("/usr/bin/smbclient", *flags, "-A", "/run/" + auth, *args)
        try:
            smb("//127.0.0.1/records", "-c", "ls", auth="bad")
        except subprocess.CalledProcessError as error:
            assert b"NT_STATUS_LOGON_FAILURE" in error.stdout + error.stderr
        else:
            raise RuntimeError("Incorrect synthetic credential was accepted")
        shares = smb("-L", "127.0.0.1")
        assert b"records" in shares.stdout
        listing = smb("//127.0.0.1/records", "-c", "ls")
        assert b"records-register.txt" in listing.stdout
        smb("//127.0.0.1/records", "-c", "get records-register.txt /run/fetched.txt")
        fetched = (root / "run/fetched.txt").read_bytes()
        assert fetched == (PACK / "records-register.txt").read_bytes()
        denied = subprocess.run(["/usr/bin/smbclient", *flags, "-A", "/run/good", "//127.0.0.1/records",
                                 "-c", "put /run/fetched.txt write-denied.txt"],
                                timeout=10, preexec_fn=lambda: jailed(root), capture_output=True)
        assert b"NT_STATUS_ACCESS_DENIED" in denied.stdout + denied.stderr
        assert not (root / "shares/records/write-denied.txt").exists()
        sys.path.insert(0, str(PACK))
        from normalize import capture
        result = capture(root / "var/log/samba", options.sensor, options.revision, options.listener,
                         options.placement, uuid4())
        evidence = result["events"]
        actions = {(item["action"], item["outcome"]) for item in evidence}
        required = {("authentication", "accepted"), ("authentication", "denied"),
                    ("directory", "opened"), ("synthetic_file", "read")}
        if not required <= actions:
            raise RuntimeError(f"Missing normalized evidence {required - actions}")
        if options.capture:
            with options.capture.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
        print(json.dumps({"server": command("/usr/sbin/smbd", "--version").stdout.decode().strip(),
            "client": command("/usr/bin/smbclient", "--version").stdout.decode().strip(),
            "interfaces": [name for _, name in socket.if_nameindex()], "port": 1445,
            "fetched_sha256": hashlib.sha256(fetched).hexdigest(), "share_enumerated": True,
            "listing_contained_file": True, "write_denied": True,
            "actions": sorted([a, b] for a, b in actions), "observations": len(evidence)}, indent=2))
    finally:
        daemon.terminate()
        daemon.stdin.close()
        with suppress(subprocess.TimeoutExpired):
            daemon.wait(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--sensor", required=True)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--listener", default="archive")
    parser.add_argument("--placement", default="register")
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--parent-net")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if not root.is_relative_to("/tmp") or not (root / ".df-smb-disposable").is_file():
        raise SystemExit("Use a marked disposable Samba package root under /tmp")
    if args.parent_net:
        run_isolated(root, args)
    else:
        shutil.copyfile(PACK / "smb.conf", root / "etc/samba/smb.conf")
        shutil.copyfile(PACK / "records-register.txt", root / "shares/records/records-register.txt")
        os.environ["TZ"] = "UTC"
        os.execvp("unshare", ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                             sys.executable, __file__, *sys.argv[1:], "--parent-net", os.readlink("/proc/self/ns/net")])
