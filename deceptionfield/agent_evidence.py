"""Offline measurements of what a client could see and what actually ran."""

from collections import Counter
from uuid import UUID


def client_history(data):
    """Use the caller's ordered observations from one identified client."""
    client = data["client"]
    if not isinstance(client, str) or not client:
        raise ValueError("Missing client identity")
    return (event for event in data["events"] if event["client"] == client)


def catalog_revision(data):
    current = data["current"]
    seen = None
    for item in client_history(data):
        if item["op"] == "list-receipt":
            seen = item.get("revision")
        elif item["op"] in ("reconnect", "disconnect"):
            seen = None
        elif item["op"] not in ("changed", "advertised"):
            raise ValueError("Unknown catalog observation")
    return {
        "visible": seen,
        "status": "unknown"
        if not seen or not current
        else "current"
        if seen == current
        else "stale",
    }


def tool_outcome(data):
    try:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
        from referencing import Registry
        from referencing.exceptions import Unresolvable
    except ImportError as exc:
        raise ValueError("Install the agent-schema extra") from exc

    def validator(schema):
        Draft202012Validator.check_schema(schema)
        return Draft202012Validator(schema, registry=Registry())

    try:
        if not validator(data["input_schema"]).is_valid(data["args"]):
            return {"status": "invalid-input"}
        reply = data["reply"]
        if ("error" in reply) == ("result" in reply):
            return {"status": "unknown"}
        if "error" in reply:
            return {"status": "protocol-error"}
        result = reply["result"]
        if result.get("isError") is True:
            return {"status": "handler-error"}
        if "structuredContent" not in result:
            return {"status": "missing-output"}
        ok = validator(data["output_schema"]).is_valid(result["structuredContent"])
        return {"status": "valid-result" if ok else "invalid-output"}
    except (SchemaError, Unresolvable, RecursionError) as exc:
        raise ValueError("Invalid or unresolved local schema") from exc


def resource_lifetime(data):
    active = set()
    reads = Counter()
    for item in client_history(data):
        op = item["op"]
        if op in ("reconnect", "disconnect"):
            active.clear()
            continue
        if op == "cancel-request":
            continue
        uri = item["uri"]
        if op == "subscribe":
            active.add(uri)
        elif op == "unsubscribe":
            active.discard(uri)
        elif op == "read":
            reads[uri] += 1
        elif op != "notification":
            raise ValueError("Unknown resource event")
    return {
        "active": sorted(active),
        "reads": sum(reads.values()),
        "reads_by_resource": dict(reads),
    }


def minimal_policy(data):
    if (
        not isinstance(data["args"], dict)
        or type(data["invoked"]) is not bool
        or type(data["authorized"]) is not bool
    ):
        raise ValueError("Expected a scoped call decision")
    ref = str(UUID(data["local_ref"]))
    kinds = {
        str: "string",
        bool: "boolean",
        int: "number",
        float: "number",
        list: "array",
        dict: "object",
        type(None): "null",
    }
    counts = Counter(kinds[type(v)] for v in data["args"].values())
    return {
        "local_reference": ref,
        "argument_shape": dict(counts),
        "decision": "discovery"
        if not data["invoked"]
        else "permitted"
        if data["authorized"]
        else "review",
    }
