"""Real OpenSSH runs in a private Linux network namespace against an unprivileged, read-only chroot."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import time


PACK = Path(__file__).resolve().parents[1] / "deployment/packs/ssh/archive_shell.py"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=20, capture_output=True, **kwargs)


def isolated(args, root):
    if os.readlink("/proc/self/ns/net") == args.parent_net or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("Empty network namespace required")
    run("mount", "--make-rprivate", "/")
    run("ip", "link", "set", "lo", "up")
    run("mount", "--bind", root, root)
    run("mount", "-o", "remount,ro,bind,nosuid,nodev", root)
    for directory in ["dev", "run"]:
        run("mount", "-t", "tmpfs", "-o", "size=1m,nosuid,nodev,noexec,mode=0755", "tmpfs", root / directory)
    for name in ("null", "urandom"):
        (root / "dev" / name).touch()
        run("mount", "--bind", "/dev/" + name, root / "dev" / name)
    with tempfile.TemporaryDirectory() as td:
        conf = Path(td)
        for key in (root / "run/host.key", conf / "synthetic", conf / "unknown"):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        os.chown(root / "run/host.key", 65534, 65534)
        shutil.copyfile(conf / "synthetic.pub", root / "run/authorized.pub")
        os.chmod(root / "run/authorized.pub", 0o444)
        public = (root / "run/host.key.pub").read_text().split()[:2]
        hosts = conf / "known_hosts"
        hosts.write_text("[127.0.0.1]:2222 " + " ".join(public) + "\n")

        def jail():
            os.chroot(root)
            os.chdir("/")
            resource.setrlimit(resource.RLIMIT_AS, (384 << 20, 384 << 20))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
            resource.setrlimit(resource.RLIMIT_CPU, (25, 25))
            if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0):
                raise OSError("no_new_privs failed")
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)

        cmd = ["/usr/bin/python3", "-I", "-B", "/opt/df/archive_shell.py", "--revision", str(args.revision),
               "--listener", args.listener, "--placement", args.placement]
        daemon = subprocess.Popen(cmd, preexec_fn=jail, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, start_new_session=True)
        try:
            for _ in range(80):
                if daemon.poll() is not None:
                    raise RuntimeError("SSH adapter failed before qualification: " + daemon.stderr.read(512).decode())
                with socket.socket() as sock:
                    if sock.connect_ex(("127.0.0.1", 2222)) == 0:
                        break
                time.sleep(.05)
            def ssh(key, commands):
                return subprocess.run(["ssh", "-F", "/dev/null", "-T", "-p", "2222", "-o", "BatchMode=yes",
                    "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                    "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={hosts}",
                    "-i", conf / key, "records@127.0.0.1"], input=commands, capture_output=True, timeout=12)

            denied = ssh("unknown", b"exit\n")
            assert denied.returncode == 255 and b"Permission denied" in denied.stderr
            result = ssh("synthetic", b"pwd\nls\ncd records\npwd\nls\ncat register.txt\nunavailable\nexit\n")
            if result.returncode:
                detail = daemon.stderr.read(1600) if daemon.poll() is not None else b"adapter active"
                raise RuntimeError(f"Client exit {result.returncode} after {len(result.stdout)} output bytes: {detail!r}")
            assert result.stdout.splitlines() == [b"Records archive", b"/archive", b"records/", b"/archive/records",
                                                   b"register.txt", b"RC-018  Facilities  Received", b"Command unavailable"]
            reset = ssh("synthetic", b"pwd\nexit\n")
            assert reset.returncode == 0 and b"/archive\n" in reset.stdout
            daemon.terminate()
            out, _ = daemon.communicate(timeout=3)
            if len(out) > 65536:
                raise RuntimeError("SSH projection exceeded capture limit")
            events = [json.loads(s) for s in out.splitlines()]
            if not 1 <= len(events) <= 100:
                raise RuntimeError("SSH event count outside commissioning bounds")
            capture = {"profile": "ssh-records/1", "sensor": args.sensor, "events": events}
            if args.capture:
                with args.capture.open("x", encoding="utf-8") as stream:
                    json.dump(capture, stream, indent=2)
                    stream.flush()
                    os.fsync(stream.fileno())
            print(json.dumps({"openssh": run("ssh", "-V").stderr.decode().strip(),
                "paramiko": run("chroot", root, "/usr/bin/python3", "-c", "import paramiko;print(paramiko.__version__)").stdout.decode().strip(),
                "interfaces": [n for _, n in socket.if_nameindex()], "shell_sha256": hashlib.sha256(PACK.read_bytes()).hexdigest(),
                "unrecognized_key_denied": True, "unknown_command_refused": True, "cwd_reset": True,
                "actions": sorted({e["action"] + "/" + e["outcome"] for e in events}), "events": len(events)}, indent=2))
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--sensor", required=True)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--listener", default="shell")
    parser.add_argument("--placement", default="register")
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--parent-net")
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if not root.is_relative_to("/tmp") or not (root / ".df-ssh-disposable").is_file():
        raise SystemExit("Use a marked disposable SSH package root under /tmp")
    if args.parent_net:
        isolated(args, root)
    else:
        shutil.copyfile(PACK, root / "opt/df/archive_shell.py")
        os.chmod(root / "opt/df/archive_shell.py", 0o444)
        os.execvp("unshare", ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                              sys.executable, __file__, *sys.argv[1:], "--parent-net", os.readlink("/proc/self/ns/net")])
