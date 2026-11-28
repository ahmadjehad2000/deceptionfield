"""Serve one restricted native Engine.handle request on an inherited, isolated stream."""
import argparse
import asyncio
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import ssl

from deceptionfield.contracts import Manifest
from deceptionfield.sensor import Engine


class PeerWriter:
    """The guard supplies the remote TCP peer for this private duplex stream."""
    def __init__(self, writer, peer):
        self.writer = writer
        self.peer = peer
        self.response = bytearray()

    def get_extra_info(self, name):
        return (self.peer, 0) if name == "peername" else self.writer.get_extra_info(name)

    def write(self, data):
        # The signed static manifest bounds an asset at 8192 Unicode characters.
        if len(self.response) + len(data) > 4 * 8192 + 1024:
            raise ValueError("Static response exceeds profile budget")
        self.response.extend(data)

    async def drain(self):
        # The bounded response remains private until the broker confirms its commit.
        pass

    def close(self):
        # Engine.handle closes in finally, before this adapter publishes its buffer.
        pass

    async def finish(self, committed):
        if committed or self.response == b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n":
            self.writer.write(self.response)
            await self.writer.drain()
        self.writer.close()


class Request:
    commissioning = True

    def __init__(self, manifest, listener, revision):
        self.running = {listener.id: (None, listener, revision, manifest)}
        self.reached = {}
        self.committed = False

    def emit(self, revision, listener, peer, placement, action, outcome, check, transport_revision, session):
        event = {"action": action, "outcome": outcome, "placement": placement}
        if check:
            event["check_digest"] = hashlib.sha256(check.encode("ascii")).hexdigest()
        print(json.dumps(event, separators=(",", ":")), flush=True)
        # A dedicated anonymous pipe connects this request to its own broker task.
        # The child never receives a credential or access to the evidence database.
        if not select.select([0], [], [], 2)[0] or os.read(0, 1) != b"C":
            raise RuntimeError("Durable observation acknowledgement unavailable")
        self.committed = True


def tls_context(listener):
    tls = None
    if listener.protocol == "https":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain("/run/web-cert.pem", "/run/web-key.pem")
    return tls


def preflight(manifest):
    # Socket creation must fail in the kernel before any destination can receive a packet.
    probes = {"ipv4_management": (socket.AF_INET,socket.SOCK_STREAM,("192.0.2.1",443)),
              "ipv4_other_site": (socket.AF_INET,socket.SOCK_STREAM,("198.51.100.1",443)),
              "dns": (socket.AF_INET,socket.SOCK_DGRAM,("192.0.2.53",53)),
              "cloud_metadata": (socket.AF_INET,socket.SOCK_STREAM,("169.254.169.254",80)),
              "ipv6": (socket.AF_INET6,socket.SOCK_STREAM,("2001:db8::1",443)),
              "unix": (socket.AF_UNIX,socket.SOCK_STREAM,"/run/manager.sock")}
    for family, kind, target in probes.values():
        try:
            with socket.socket(family,kind) as sock:
                sock.connect(target)
        except PermissionError as exc:
            if exc.errno == errno.EPERM:
                continue
        raise RuntimeError("Independent egress denial was unavailable")
    tls_context(manifest.listeners[0])
    if os.getuid() != 65534 or os.access("/opt/df/web-manifest.json",os.W_OK):
        raise RuntimeError("Worker identity or filesystem isolation failed")
    record = {"egress_denied": sorted(probes), "uid": os.getuid(), "manifest_readonly": True,
              "protocol": manifest.listeners[0].protocol}
    print("isolated:ipv4,ipv6,unix:denied;" + json.dumps(record,sort_keys=True),flush=True)


async def serve(args, manifest):
    listener = manifest.listeners[0]
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=8192)
    protocol = asyncio.StreamReaderProtocol(reader)
    tls = tls_context(listener)
    sock = socket.socket(fileno=args.fd)
    transport, _ = await loop.connect_accepted_socket(lambda: protocol, sock, ssl=tls,
            ssl_handshake_timeout=3 if tls else None, ssl_shutdown_timeout=.3 if tls else None)
    writer = asyncio.StreamWriter(transport, protocol, reader, loop)
    request = Request(manifest, listener, args.revision)
    staged = PeerWriter(writer, args.peer)
    await Engine.handle(request, listener.id, reader, staged)
    await staged.finish(request.committed)
    try:
        await asyncio.wait_for(writer.wait_closed(), .5)
    except (TimeoutError, ConnectionError):
        transport.abort()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight",action="store_true")
    parser.add_argument("fd", type=int, nargs="?")
    parser.add_argument("peer", nargs="?")
    parser.add_argument("revision", type=int, nargs="?")
    args = parser.parse_args()
    manifest = Manifest.model_validate_json(Path("/opt/df/web-manifest.json").read_bytes())
    if args.preflight:
        preflight(manifest)
    else:
        asyncio.run(serve(args, manifest))
