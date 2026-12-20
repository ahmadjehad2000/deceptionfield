"""A minimal MaxMind DB writer for tests: enough of the format to build small databases that the reader in
deceptionfield/enrich/mmdb.py must read the way it reads DB-IP Lite."""
import ipaddress
import struct

MARKER = b"\xab\xcd\xefMaxMind.com"


def _control(kind, size):
    if size < 29:
        head, extra = size, b""
    elif size < 285:
        head, extra = 29, bytes([size - 29])
    elif size < 65821:
        head, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        head, extra = 31, (size - 65821).to_bytes(3, "big")
    if kind <= 7:
        return bytes([(kind << 5) | head]) + extra
    return bytes([head, kind - 7]) + extra


def encode(value):
    if isinstance(value, bool):
        return _control(14, int(value))
    if isinstance(value, str):
        raw = value.encode()
        return _control(2, len(raw)) + raw
    if isinstance(value, bytes):
        return _control(4, len(value)) + value
    if isinstance(value, float):
        return _control(3, 8) + struct.pack(">d", value)
    if isinstance(value, int):
        if value < 0:
            raw = value.to_bytes(4, "big", signed=True)
            return _control(8, 4) + raw
        width = max(1, (value.bit_length() + 7) // 8)
        kind = 6 if width <= 4 else 9 if width <= 8 else 10
        return _control(kind, width) + value.to_bytes(width, "big")
    if isinstance(value, dict):
        return _control(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    if isinstance(value, list):
        return _control(11, len(value)) + b"".join(encode(v) for v in value)
    raise TypeError(type(value))


def _record(record_size, left, right):
    if record_size == 24:
        return left.to_bytes(3, "big") + right.to_bytes(3, "big")
    if record_size == 28:
        return (left & 0xFFFFFF).to_bytes(3, "big") + bytes([((left >> 24) << 4) | (right >> 24)]) + (
            right & 0xFFFFFF).to_bytes(3, "big")
    return left.to_bytes(4, "big") + right.to_bytes(4, "big")


def build(networks, ip_version=6, record_size=24, database_type="Test", metadata=None):
    """A database of {network: record}. In an IPv6 database, IPv4 networks live under ::/96."""
    root = {}
    for network, record in networks.items():
        net = ipaddress.ip_network(network)
        bits, value = net.max_prefixlen, int(net.network_address)
        prefix = net.prefixlen
        if ip_version == 6 and net.version == 4:
            bits, prefix = 128, prefix + 96
        node = root
        for depth in range(prefix):
            bit = (value >> (bits - 1 - depth)) & 1  # An IPv4 value under ::/96 is the same integer.
            if depth == prefix - 1:
                node[bit] = ("data", record)
            else:
                child = node.get(bit)
                if not isinstance(child, dict):
                    child = node[bit] = {}
                node = child
    nodes = []
    queue = [root]
    while queue:
        node = queue.pop(0)
        nodes.append(node)
        for bit in (0, 1):
            if isinstance(node.get(bit), dict):
                queue.append(node[bit])
    index = {id(node): i for i, node in enumerate(nodes)}
    data, offsets = b"", {}
    for node in nodes:
        for bit in (0, 1):
            child = node.get(bit)
            if isinstance(child, tuple):
                key = repr(child[1])
                if key not in offsets:
                    offsets[key] = len(data)
                    data += encode(child[1])
    count = len(nodes)
    tree = b""
    for node in nodes:
        records = []
        for bit in (0, 1):
            child = node.get(bit)
            if isinstance(child, dict):
                records.append(index[id(child)])
            elif isinstance(child, tuple):
                records.append(count + 16 + offsets[repr(child[1])])
            else:
                records.append(count)
        tree += _record(record_size, *records)
    meta = {"binary_format_major_version": 2, "binary_format_minor_version": 0, "build_epoch": 1_700_000_000,
            "database_type": database_type, "description": {"en": "test"}, "ip_version": ip_version,
            "languages": ["en"], "node_count": count, "record_size": record_size, **(metadata or {})}
    return tree + b"\x00" * 16 + data + MARKER + encode(meta)
