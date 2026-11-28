"""Privileged, fixed-function Linux launcher for a single records SSH stream."""
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import resource
import signal
import socket
import subprocess
import sys


def require_root_file(path):
    st = path.lstat()
    if st.st_uid or st.st_mode & 0o022 or not path.is_file() or path.is_symlink():
        raise ValueError("Trusted pack entry must be a root-owned regular file")


def restrict_syscalls(anonymous_pair=False):
    sc = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    sc.seccomp_init.argtypes = [ctypes.c_uint32]
    sc.seccomp_init.restype = ctypes.c_void_p
    sc.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    sc.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    sc.seccomp_load.argtypes = [ctypes.c_void_p]
    sc.seccomp_release.argtypes = [ctypes.c_void_p]
    context = sc.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not context:
        raise OSError("seccomp_init")
    try:
        for name in ("socket","connect","bind","listen","accept","accept4","sendmsg","sendmmsg",
                     "recvmsg","recvmmsg","io_uring_setup","unshare","setns","mount","ptrace","bpf"):
            number = sc.seccomp_syscall_resolve_name(name.encode())
            if number < 0 or sc.seccomp_rule_add(context, 0x00050000 | errno.EPERM, number, 0):
                raise OSError("Unable to install isolation rule: " + name)
        syscall = sc.seccomp_syscall_resolve_name(b"socketpair")
        if anonymous_pair:
            # asyncio wakes its selector with an anonymous local pair. No socket
            # creation, bind, connect, accept or descriptor transfer is permitted.
            class Comparison(ctypes.Structure):
                _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_uint), ("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]
            sc.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                                  ctypes.c_uint, ctypes.POINTER(Comparison)]
            condition = Comparison(0, 1, socket.AF_UNIX, 0)  # SCMP_CMP_NE
            denied = sc.seccomp_rule_add_array(context, 0x00050000 | errno.EPERM, syscall, 1, ctypes.byref(condition))
        else:
            denied = sc.seccomp_rule_add(context, 0x00050000 | errno.EPERM, syscall, 0)
        if syscall < 0 or denied:
            raise OSError("Unable to constrain socketpair")
        if sc.seccomp_load(context):
            raise OSError("Unable to activate isolation filter")
    finally:
        sc.seccomp_release(context)


def run():
    phase, owner, root_text, expected, mode, *args = sys.argv[1:]
    libc = ctypes.CDLL(None, use_errno=True)
    if phase == "launch":
        # Losing the broker kills unshare; --kill-child then terminates the PID namespace.
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != int(owner):
            raise RuntimeError("Owner unavailable")
        argv = ["/usr/bin/unshare", "--net", "--ipc", "--mount", "--pid", "--fork", "--kill-child",
                "--propagation", "private", "--", sys.executable, "-I", __file__, "jail",
                os.readlink("/proc/self/ns/net"), root_text, expected, mode, *args]
        os.execv(argv[0], argv)
    if phase != "jail" or os.getpid() != 1 or os.readlink("/proc/self/ns/net") == owner or socket.if_nameindex() != [(1,"lo")]:
        raise RuntimeError("Private PID and network namespaces required")
    root = Path(root_text).resolve(strict=True)
    if root == Path("/") or root.stat().st_uid or root.stat().st_mode & 0o022:
        raise ValueError("Dedicated root-owned pack root required")
    web = mode in ("probe-web", "serve-web")
    if web:
        profile = args.pop(0)
        if profile not in ("native-http/1", "native-https/1"):
            raise ValueError("Unrecognized web isolation profile")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from web_profile import runtime_digest
        digest = runtime_digest(root, profile)
        if profile == "native-https/1":
            require_root_file(root / "run/web-key.pem")
    else:
        for name in ("opt/df/archive_shell.py", "run/host.key", "run/authorized.pub"):
            require_root_file(root / name)
        digest = hashlib.sha256((root / "opt/df/archive_shell.py").read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError("Runtime digest mismatch")
    subprocess.run(["/usr/bin/mount", "--bind", root, root], check=True, timeout=3)
    subprocess.run(["/usr/bin/mount", "-o", "remount,ro,bind,nosuid,nodev", root], check=True, timeout=3)
    for kind, hard in ((resource.RLIMIT_AS,384<<20), (resource.RLIMIT_NOFILE,48),
                       (resource.RLIMIT_NPROC,128), (resource.RLIMIT_CPU,24),
                       (resource.RLIMIT_CORE,0), (resource.RLIMIT_FSIZE,0)):
        resource.setrlimit(kind, (hard,hard))
    if libc.prctl(38,1,0,0,0):
        raise OSError("no_new_privileges")
    # Load host libseccomp before chroot. It never becomes accessible to pack code.
    restrict_syscalls(anonymous_pair=web)
    os.chroot(root)
    os.chdir("/")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    if os.geteuid() == 0 or os.getgroups():
        raise RuntimeError("Privilege drop failed")
    if mode in ("probe", "probe-web"):
        for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
            try:
                socket.socket(family).close()
            except PermissionError:
                continue
            raise RuntimeError("Socket creation was permitted")
        if os.access("/opt/df", os.W_OK) or (not web and not os.access("/run/host.key", os.R_OK)):
            raise RuntimeError("Pack storage permissions failed")
        if web:
            program = "/usr/bin/python3"
            os.execve(program,[program,"-I","-B","/opt/df/web_session.py","--preflight"],
                      {"LANG":"C.UTF-8", "PATH":"/usr/bin:/bin"})
        print("isolated:ipv4,ipv6,unix:denied;uid=65534;readonly", flush=True)
        return
    if mode == "serve-web" and len(args) == 5:
        fd, peer, revision, listener, placement = args
        program = "/usr/bin/python3"
        os.execve(program, [program, "-I", "-B", "/opt/df/web_session.py", fd, peer, revision],
                  {"LANG":"C.UTF-8", "PATH":"/usr/bin:/bin"})
    if mode != "serve" or len(args) != 5:
        raise ValueError("Invalid worker command")
    fd, peer, revision, listener, placement = args
    program = "/usr/bin/python3"
    os.execve(program, [program, "-I", "-B", "/opt/df/archive_shell.py", "--revision", revision,
                        "--listener", listener, "--placement", placement, "--connected-fd", fd, "--peer", peer],
              {"LANG":"C.UTF-8", "PATH":"/usr/bin:/bin"})


if __name__ == "__main__":
    run()
