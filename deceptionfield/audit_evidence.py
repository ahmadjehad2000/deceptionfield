"""Produce a body-free decision for exactly one Kubernetes audit request."""


def audit_decision(data):
    events = data["events"]
    ids = {r["auditID"] for r in events}
    if len(ids) != 1:
        raise ValueError("Expected one audit ID")
    stages = set()
    codes = set()
    for r in events:
        if r.get("level") not in ("Metadata", "Request", "RequestResponse"):
            continue
        stages.add(r["stage"])
        if r["stage"] == "ResponseComplete":
            code = r.get("responseStatus", {}).get("code")
            if type(code) is int and 100 <= code <= 599:
                codes.add(code)
    result = "unknown"
    if "Panic" not in stages and len(codes) == 1:
        code = codes.pop()
        result = (
            "completed"
            if 200 <= code < 300
            else "rejected"
            if code >= 400
            else "unknown"
        )
    elif (
        stages & {"RequestReceived", "ResponseStarted"}
        and "ResponseComplete" not in stages
        and "Panic" not in stages
    ):
        result = "attempt"
    return {"audit_id": ids.pop(), "result": result}
