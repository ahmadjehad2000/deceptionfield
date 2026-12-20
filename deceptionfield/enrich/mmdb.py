"""A reader of the MaxMind DB file format (https://maxmind.github.io/MaxMind-DB/), the open format DB-IP Lite ships in.

Pure Python over an mmap: the binary search tree of record sizes 24, 28 and 32, the data section decoder, and
IPv4 lookups in an IPv6 tree (under ::/96). Nothing here trusts the file: a pointer, size or depth outside the
file is a MalformedDatabase, never a crash or a loop.
"""
import ipaddress
import mmap
import struct
from pathlib import Path

MARKER = b"\xab\xcd\xefMaxMind.com"
METADATA_SEARCH = 128 * 1024
SEPARATOR = 16
MAX_DEPTH = 32  # Nesting of maps and arrays; real databases use 3 or 4.


class MalformedDatabase(ValueError):
    pass


class Reader:
    def __init__(self, path):
        self.path = Path(path)
        with open(self.path, "rb") as handle:
            self._buffer = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            self._open()
        except (IndexError, KeyError, TypeError, struct.error, RecursionError) as error:
            self.close()
            raise MalformedDatabase(f"Not a MaxMind DB file: {error}") from None
        except MalformedDatabase:
            self.close()
            raise

    @classmethod
    def from_bytes(cls, data):
        reader = cls.__new__(cls)
        reader.path = None
        reader._buffer = data
        try:
            reader._open()
        except (IndexError, KeyError, TypeError, struct.error) as error:
            raise MalformedDatabase(f"Not a MaxMind DB file: {error}") from None
        return reader

    def _open(self):
        buffer = self._buffer
        start = max(0, len(buffer) - METADATA_SEARCH)
        at = buffer.rfind(MARKER, start)
        if at < 0:
            raise MalformedDatabase("No MaxMind DB metadata")
        self._data_start = at + len(MARKER)
        metadata, _ = Decoder(buffer, self._data_start, pointer_base=self._data_start).decode(self._data_start)
        if not isinstance(metadata, dict):
            raise MalformedDatabase("The metadata is not a map")
        self.metadata = metadata
        self.node_count = int(metadata["node_count"])
        self.record_size = int(metadata["record_size"])
        self.ip_version = int(metadata["ip_version"])
        if self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6):
            raise MalformedDatabase("Unsupported record size or IP version")
        self._node_bytes = self.record_size // 4
        self._tree_size = self._node_bytes * self.node_count
        if self._tree_size + SEPARATOR > at:
            raise MalformedDatabase("The search tree is larger than the file")
        self._data = Decoder(buffer, self._tree_size + SEPARATOR, pointer_base=self._tree_size + SEPARATOR,
                             limit=at)
        self._ipv4_start = None

    @property
    def database_type(self):
        return str(self.metadata.get("database_type", ""))

    @property
    def build_epoch(self):
        return int(self.metadata.get("build_epoch", 0))

    def close(self):
        if isinstance(self._buffer, mmap.mmap):
            self._buffer.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _record(self, node, index):
        if node >= self.node_count:
            raise MalformedDatabase("A search tree node outside the tree")
        base = node * self._node_bytes
        buffer = self._buffer
        if self.record_size == 24:
            at = base + index * 3
            return int.from_bytes(buffer[at:at + 3], "big")
        if self.record_size == 28:
            if index == 0:
                return ((buffer[base + 3] & 0xF0) << 20) | int.from_bytes(buffer[base:base + 3], "big")
            return ((buffer[base + 3] & 0x0F) << 24) | int.from_bytes(buffer[base + 4:base + 7], "big")
        at = base + index * 4
        return int.from_bytes(buffer[at:at + 4], "big")

    def _start(self, bits):
        if self.ip_version == 4 or bits == 128:
            return 0
        if self._ipv4_start is None:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self._ipv4_start = node
        return self._ipv4_start

    def lookup(self, address):
        """The record of `address` (a str or ipaddress object), or None; with the prefix length it matched."""
        record, prefix = self.lookup_prefix(address)
        return record

    def lookup_prefix(self, address):
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and self.ip_version == 4:
            return None, 0
        bits = 32 if ip.version == 4 else 128
        value = int(ip)
        node = self._start(bits)
        depth = 0
        while depth < bits and node < self.node_count:
            bit = (value >> (bits - 1 - depth)) & 1
            node = self._record(node, bit)
            depth += 1
        if node == self.node_count:
            return None, depth
        if node < self.node_count:
            raise MalformedDatabase("The search tree is deeper than an address")
        offset = node - self.node_count - SEPARATOR
        value, _ = self._data.decode(self._data.base + offset)
        return value, depth


class Decoder:
    def __init__(self, buffer, base, pointer_base, limit=None):
        self.buffer = buffer
        self.base = base
        self.pointer_base = pointer_base
        self.limit = len(buffer) if limit is None else limit

    def _take(self, at, size):
        end = at + size
        if at < 0 or end > len(self.buffer):
            raise MalformedDatabase("Data past the end of the file")
        return self.buffer[at:end], end

    def decode(self, at, depth=0):
        if depth > MAX_DEPTH:
            raise MalformedDatabase("Data nested too deeply")
        (control,), at = self._take(at, 1)
        kind = control >> 5
        if kind == 1:  # Pointer: decoded where it points, the caller continues after the pointer.
            target, at = self._pointer(control, at)
            value, _ = self.decode(target, depth + 1)
            return value, at
        if kind == 0:
            (extended,), at = self._take(at, 1)
            kind = 7 + extended
            if kind < 8:
                raise MalformedDatabase("Invalid extended type")
        size, at = self._size(control, at)
        if kind == 2:
            raw, at = self._take(at, size)
            return bytes(raw).decode("utf-8", "replace"), at
        if kind == 3:
            if size != 8:
                raise MalformedDatabase("A double is 8 bytes")
            raw, at = self._take(at, 8)
            return struct.unpack(">d", raw)[0], at
        if kind == 4:
            raw, at = self._take(at, size)
            return bytes(raw), at
        if kind in (5, 6, 9, 10):
            if size > {5: 2, 6: 4, 9: 8, 10: 16}[kind]:
                raise MalformedDatabase("An unsigned integer too wide")
            raw, at = self._take(at, size)
            return int.from_bytes(raw, "big"), at
        if kind == 8:
            if size > 4:
                raise MalformedDatabase("An int32 too wide")
            raw, at = self._take(at, size)
            return int.from_bytes(bytes(raw).rjust(4, b"\x00" if not raw or raw[0] < 0x80 else b"\xff"), "big",
                                  signed=True), at
        if kind == 7:
            result = {}
            for _ in range(size):
                key, at = self.decode(at, depth + 1)
                if not isinstance(key, str):
                    raise MalformedDatabase("A map key is not a string")
                result[key], at = self.decode(at, depth + 1)
            return result, at
        if kind == 11:
            result = []
            for _ in range(size):
                item, at = self.decode(at, depth + 1)
                result.append(item)
            return result, at
        if kind == 14:
            return bool(size), at
        if kind == 15:
            if size != 4:
                raise MalformedDatabase("A float is 4 bytes")
            raw, at = self._take(at, 4)
            return struct.unpack(">f", raw)[0], at
        raise MalformedDatabase(f"Unknown data type {kind}")

    def _size(self, control, at):
        size = control & 0x1F
        if size < 29:
            return size, at
        extra = size - 28
        raw, at = self._take(at, extra)
        value = int.from_bytes(raw, "big")
        return {1: 29, 2: 285, 3: 65821}[extra] + value, at

    def _pointer(self, control, at):
        width = ((control >> 3) & 0x3) + 1
        raw, at = self._take(at, width)
        value = int.from_bytes(raw, "big")
        low = control & 0x7
        if width == 1:
            value = (low << 8) | value
        elif width == 2:
            value = ((low << 16) | value) + 2048
        elif width == 3:
            value = ((low << 24) | value) + 526336
        return self.pointer_base + value, at
