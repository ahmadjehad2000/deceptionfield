"""Evidence for machine identities, group changes, and explicit audit exemptions."""

import hashlib
import json


def installer_consent(data):
    """Return a tenant-local record. An optional administrator choice binds to its digest."""
    tenant = data["tenant"]
    inputs = data["inventories"]
    if not isinstance(tenant, str) or not tenant.strip() or not isinstance(inputs, list) or not inputs:
        raise ValueError("Expected a tenant and at least one principal inventory")
    inventories = {}
    residual = {}
    for record in inputs:
        principal = record["principal"]
        if not isinstance(principal, str) or not principal.strip() or principal in inventories:
            raise ValueError("Expected a unique principal within this tenant")
        views = {}
        for phase in ("before", "after"):
            grants = record[phase]
            if not isinstance(grants, list) or not all(isinstance(g, str) and g.strip() for g in grants):
                raise ValueError("Expected independently observed grant IDs")
            views[phase] = sorted(set(grants))
        inventories[principal] = views
        added = sorted(set(views["after"]) - set(views["before"]))
        if added:
            residual[principal] = added
    record = {"tenant": tenant, "inventories": inventories}
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).hexdigest()
    decision = data.get("decision")
    selection = None
    if decision is not None:
        if (decision["record_id"] != digest or decision["path"] not in ("manual", "temporary-consent")
                or type(decision["accepted"]) is not bool or not isinstance(decision["authority"], str)
                or not decision["authority"].strip()):
            raise ValueError("Expected a named decision for this exact inventory")
        selection = {key: decision[key] for key in ("authority", "record_id", "path", "accepted")}
    return {**record, "record_id": digest, "residual": residual, "selection": selection}


def machine_totals(data):
    if data["kind"] not in ("service", "managed") or not data["principal"]:
        raise ValueError("Expected a machine principal")
    records = set(data["raw"])
    groups = sorted(data["groups"], key=lambda x: x["start"])
    end = None
    total = 0
    for group in groups:
        start, stop, count = group["start"], group["end"], group["count"]
        if (
            type(start) is not int
            or type(stop) is not int
            or stop <= start
            or (end is not None and start < end)
            or type(count) is not int
            or count < 0
        ):
            break
        end = stop
        total += count
    else:
        if groups and len(records) == total:
            return {"result": "reconciled", "count": total, "person": None}
    return {"result": "indeterminate", "count": None, "person": None}


def directory_change(data):
    group = data["group"]
    before = set(data["before"])
    after = set(data["after"])
    delta_add = after - before
    delta_remove = before - after
    if data.get("audit_enabled") is not True:
        return {
            "status": "unknown",
            "added": sorted(delta_add),
            "removed": sorted(delta_remove),
        }
    reconstructed = before.copy()
    seen = False
    for change in data["changes"]:
        if change["group"] != group:
            continue
        seen = True
        op = change["op"]
        member = change["member"]
        if op == "add":
            reconstructed.add(member)
        elif op == "remove":
            reconstructed.discard(member)
        else:
            raise ValueError("Unknown change type")
    return {
        "status": "matched" if seen and reconstructed == after else "unknown",
        "added": sorted(delta_add),
        "removed": sorted(delta_remove),
    }


def audit_scope(data):
    principal = data["principal"]
    service = data["service"]
    kind = data["log_type"]
    enabled = False
    unresolved = False
    for level in data["levels"]:
        for config in level:
            if config["service"] not in ("allServices", service):
                continue
            for rule in config["auditLogConfigs"]:
                if rule["logType"] != kind:
                    continue
                enabled = True
                for member in rule.get("exemptedMembers", []):
                    if member == principal or member == "allUsers":
                        return {"status": "exempt"}
                    if (
                        member.startswith(("group:", "domain:", "principalSet:"))
                        or member == "allAuthenticatedUsers"
                    ):
                        unresolved = True
    return {"status": "included" if enabled and not unresolved else "unknown"}
