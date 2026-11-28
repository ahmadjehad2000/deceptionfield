"""One-source private TCP ingress for the fixed, independently filtered SMB service."""

from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
import os
import select
import socket
import threading
import time

PRIVATE = tuple(
    IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def bind(policy):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise ValueError("Ingress requires a separately provisioned network namespace")
    if not isinstance(policy, dict) or set(policy) != {"address", "source", "port"}:
        raise ValueError("Invalid private ingress binding")
    for name in ("address", "source"):
        addr = IPv4Address(policy[name])
        if str(addr) != policy[name] or not any(addr in net for net in PRIVATE):
            raise ValueError("Ingress requires explicit private IPv4 addresses")
    if (
        policy["source"] == policy["address"]
        or type(policy["port"]) is not int
        or not 1024 <= policy["port"] <= 65535
    ):
        raise ValueError("Invalid ingress port or source")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((policy["address"], policy["port"]))
    except BaseException:
        listener.close()
        raise
    return listener


class Relay(threading.Thread):
    """Serial, bounded sessions. Original transport peer is recorded by the trusted guard."""

    def __init__(self, listener, policy, backend, store):
        super().__init__(daemon=True)
        self.listener = listener
        self.source = policy["source"]
        self.backend = backend
        self.store = store
        self.stopping = threading.Event()
        self.ready = threading.Event()
        self.sessions = []
        self.serial = 0
        self.denied = 0
        self.error = None

    def run(self):
        try:
            self.listener.listen(4)
            self.ready.set()
            self.listener.settimeout(0.2)
            while not self.stopping.is_set():
                try:
                    client, (source, port) = self.listener.accept()
                except TimeoutError:
                    continue
                with client:
                    if source != self.source:
                        self.denied = min(self.denied + 1, 2**31 - 1)
                        continue
                    self.serial += 1
                    if len(self.sessions) >= 64:
                        self.sessions.pop(0)
                    record = dict(
                        serial=self.serial,
                        peer=source,
                        peer_port=port,
                        accepted_at=datetime.now(UTC).isoformat(),
                    )
                    self.sessions.append(record)
                    self.store(self.sessions, self.denied)
                    try:
                        with socket.create_connection(
                            self.backend, timeout=0.5
                        ) as backend:
                            client.settimeout(0.5)
                            self.forward(client, backend)
                    except (OSError, TimeoutError):
                        pass
                    record["ended_at"] = datetime.now(UTC).isoformat()
                    self.store(self.sessions, self.denied)
        except Exception as exc:
            self.error = type(exc).__name__
        finally:
            self.listener.close()

    def forward(self, client, backend):
        sockets = [client, backend]
        deadline = time.monotonic() + 300
        while not self.stopping.is_set() and time.monotonic() < deadline:
            ready, _, _ = select.select(sockets, [], [], 0.2)
            for source in ready:
                block = source.recv(32768)
                if not block:
                    return
                (backend if source is client else client).sendall(block)

    def close(self):
        self.stopping.set()
        self.join(1)
        self.listener.close()
