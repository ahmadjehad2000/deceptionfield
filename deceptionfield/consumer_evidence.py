"""Compare source constraints with an independent consumer receipt."""


def audience_receipt(request):
    approved = request["approved"]
    case = request.get("case") or {}
    expected = approved.get("audience")
    actual = case.get("audience")
    valid = all(
        isinstance(v, list) and v and all(isinstance(x, str) and x for x in v)
        for v in (expected, actual)
    )
    same = all(
        isinstance(approved.get(k), str) and approved[k] and approved[k] == case.get(k)
        for k in ("object", "revision")
    )
    return {"eligible": bool(valid and same and set(actual) == set(expected))}


def verify_history(request):
    events = request["events"]
    active = {}
    seen = set()
    for index, event in enumerate(events, 1):
        if type(event["seq"]) is not int or event["seq"] != index:
            raise ValueError("Source sequence is incomplete")
        key = event["id"]
        op = event["op"]
        if op == "create" and key not in seen:
            active[key] = event["value"]
            seen.add(key)
        elif op == "correct" and key in active:
            active[key] = event["value"]
        elif op == "delete" and key in active:
            del active[key]
        elif (
            op == "merge"
            and key in active
            and event["target"] in active
            and key != event["target"]
        ):
            del active[key]
        else:
            raise ValueError("Invalid assertion transition")
    view = request.get("consumer", {})
    return {
        "confirmed": bool(events)
        and type(view.get("through")) is int
        and view["through"] == len(events)
        and view.get("active") == active,
        "history": events,
        "source_active": active,
    }
