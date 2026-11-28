"""Bounded SSH records appliance. No OS shell, filesystem command execution or remote forwarding."""
import argparse
from base64 import b64decode
from datetime import UTC, datetime, timedelta
import hmac
import ipaddress
import json
import logging
from pathlib import Path
import re
import signal
import socket
import threading
import time
from uuid import uuid4, uuid5, NAMESPACE_URL

import paramiko


RECORD = b"RC-018  Facilities  Received\n"


class Session(paramiko.ServerInterface):
    def __init__(self, authorized, peer, binding):
        self.authorized = authorized
        self.peer = peer
        self.binding = binding
        self.lineage = uuid5(NAMESPACE_URL, "df/ssh/" + str(uuid4()))
        self.until = datetime.now(UTC) + timedelta(minutes=1)
        self.channel = False
        self.ready = threading.Event()
        self.denied = False
        self.inside = False

    def emit(self, action, outcome):
        now = datetime.now(UTC)
        if now >= self.until:
            return
        row = dict(version=1, id=str(uuid4()), revision=self.binding.revision, listener=self.binding.listener,
                   peer=self.peer, placement=self.binding.placement, action=action, outcome=outcome,
                   observed=now.isoformat(), lineage=str(self.lineage), lineage_until=self.until.isoformat())
        print(json.dumps(row, separators=(",", ":")), flush=True)

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        if username == "records" and hmac.compare_digest(key.asbytes(), self.authorized):
            return paramiko.AUTH_SUCCESSFUL
        if not self.denied:
            self.emit("ssh-auth", "key refused")
            self.denied = True
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind != "session" or self.channel:
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        self.channel = True
        self.emit("ssh-auth", "authenticated")
        return paramiko.OPEN_SUCCEEDED

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def command(self, line):
        if line == b"pwd":
            self.emit("ssh-command", "working directory")
            return b"/archive/records\n" if self.inside else b"/archive\n"
        if line == b"ls":
            self.emit("ssh-command", "listed")
            return b"register.txt\n" if self.inside else b"records/\n"
        if line in (b"cd records", b"cd .."):
            self.inside = line == b"cd records"
            self.emit("ssh-command", "changed directory")
            return b""
        if line == b"cat register.txt" and self.inside:
            self.emit("ssh-file", "file read")
            return RECORD
        self.emit("ssh-command", "unavailable")
        return b"Command unavailable\n"


def handle(conn, key, authorized, binding):
    session = Session(authorized, binding.peer or conn.getpeername()[0], binding)
    with paramiko.Transport(conn, disabled_algorithms={"kex": ["diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"]}) as transport:
        transport.local_version = "SSH-2.0-RecordsArchive_1.0"
        transport.add_server_key(key)
        transport.banner_timeout = transport.auth_timeout = 4
        started = threading.Event()
        transport.start_server(event=started, server=session)
        if not started.wait(4):
            return
        channel = transport.accept(5)
        if channel is None or not session.ready.wait(3):
            return
        session.emit("ssh-session", "opened")
        deadline = time.monotonic() + 15
        channel.settimeout(2)
        try:
            channel.sendall(b"Records archive\n")
            with channel.makefile("rb") as lines:
                for _ in range(16):
                    if time.monotonic() >= deadline:
                        break
                    line = lines.readline(129)
                    if not line or len(line) > 128 or not line.endswith(b"\n"):
                        break
                    command = line.rstrip(b"\r\n")
                    if command == b"exit":
                        break
                    response = session.command(command)
                    if response:
                        channel.sendall(response)
            channel.send_exit_status(0)
        finally:
            session.emit("ssh-session", "closed")
            channel.close()
            # Allow the client's channel-close confirmation before tearing down the TCP transport.
            transport.join(timeout=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--listener", required=True)
    parser.add_argument("--placement", required=True)
    parser.add_argument("--connected-fd", type=int, help="Private UNIX stream handed down by the site guard")
    parser.add_argument("--peer", type=ipaddress.ip_address, help="Transport peer supplied by the site guard")
    args = parser.parse_args()
    if (args.connected_fd is None) != (args.peer is None):
        parser.error("connected-fd and peer must be supplied together")
    if args.peer:
        args.peer = str(args.peer)
    if args.revision <= 0 or not all(re.fullmatch(r"[a-z][a-z0-9-]{0,62}", s) for s in (args.listener, args.placement)):
        raise SystemExit("Invalid placement binding")
    # Credentials, usernames and arbitrary command text never enter application or transport logs.
    logging.disable(logging.CRITICAL)
    def end_session(signum, frame):
        raise TimeoutError("Session time limit")
    signal.signal(signal.SIGALRM, end_session)
    authorized = b64decode(Path("/run/authorized.pub").read_bytes().split()[1], validate=True)
    key = paramiko.Ed25519Key.from_private_key_file("/run/host.key")
    if args.connected_fd is not None:
        with socket.socket(fileno=args.connected_fd) as supplied:
            if supplied.family != socket.AF_UNIX or supplied.type != socket.SOCK_STREAM:
                raise SystemExit("Guard supplied an invalid transport")
            signal.alarm(25)
            handle(supplied, key, authorized, args)
        raise SystemExit(0)
    with socket.create_server(("127.0.0.1", 2222), backlog=4) as server:
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    signal.alarm(25)
                    handle(conn, key, authorized, args)
                except (EOFError, OSError, paramiko.SSHException):
                    pass
                finally:
                    signal.alarm(0)
