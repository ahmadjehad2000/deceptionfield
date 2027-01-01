"""Take a client's decoy plan over to machines that already run (docs/agent.md, "Placement").

Saving a plan changes no agent: a new one starts with it, and a file item is placed once. Here an admin sees, per agent,
what the plan would change on it and applies it to the agents they pick. Three things decide the comparison (`compare`):

- a plan item that goes on the agent (onboarding.goes_on) and is missing there is added, and one that is there but
  differs is brought to the plan's words and place, with what stood there before shown;
- a decoy that came from the plan once and is no longer in it is taken away. Its id says so: every id a plan of this
  client ever had is in the audit log, or is one of the template's;
- everything else on the agent is its own (listeners, ports, servers, exceptions, decoys written for it alone): it stays
  as it is and is listed.

The answer carries the sensor's generation and a digest of the plan, and applying asks for both, so what is applied is
what was shown.
"""
import json

from django.db import transaction

from . import audit, breadcrumbs, decoys, deploykit, onboarding, quiet, services, tenancy
from .models import AuditEvent, Sensor

FIELDS = {"title": "Title", "audience": "Audience", "owner": "Owner", "path": "Address", "file_name": "File name",
          "file_location": "Folder", "edit": "Kind", "accounts": "Accounts"}
SHOWN = 2000  # Characters of a text a comparison shows of each side.


class Changed(ValueError):
    """The plan or the agent is not what the preview showed."""


def sensors(client):
    """The client's sensors a plan can be applied to: live, and not a stand-in for tokens or imported records."""
    return (Sensor.objects.filter(site__client=client, retired=False).exclude(credential__startswith="!")
            .select_related("desired", "site").order_by("pk"))


def plan_digest(items) -> str:
    return services.digest(json.dumps(items, sort_keys=True))[:32]


def planned_ids(client) -> set[str]:
    """Every item id a plan of this client ever had, and those of the template."""
    ids = {item["id"] for item in (*decoys.COMMON, *decoys.INDUSTRY.values())}
    for detail in AuditEvent.objects.filter(client=client, action="client.plan").values_list("detail", flat=True):
        ids.update(row for row in (detail or {}).get("items") or () if isinstance(row, str))
    return ids


def _takes_files(sensor) -> bool:
    agent = (sensor.report or {}).get("agent")
    return isinstance(agent, dict) and deploykit.FILE_DECOY in (agent.get("capabilities") or [])


def _named(row) -> dict:
    where = row.get("path") or f"{row['file_name']} ({row['file_location']})"
    return {"id": row["id"], "title": row["title"], "where": where}


def _hidden(item) -> bool:
    """Whether an item's text is bait whose words are a secret of the host it is on, or trigger a token."""
    return breadcrumbs.is_breadcrumb(item) or decoys.is_token_item(item)


def _differences(row, text, want, words, hidden) -> list[dict]:
    """[{name, before, after}] between a placement as it is and as the plan has it."""
    found = [{"name": label, "before": _text(row.get(key)), "after": _text(want.get(key))}
             for key, label in FIELDS.items() if row.get(key) != want.get(key)]
    if text != words:
        found.append({"name": "Text", "before": "" if hidden else text[:SHOWN], "after": "" if hidden else words[:SHOWN]})
    return found


def _text(value) -> str:
    return "" if value is None else value if isinstance(value, str) else json.dumps(value)


def compare(sensor, client, items, planned) -> tuple[dict, dict | None]:
    """(what applying the plan does to this sensor, the manifest that does it; None when nothing would change)."""
    out = {"sensor": sensor.pk, "site": sensor.site_id, "group": sensor.group, "generation": sensor.generation,
           "agent": bool((sensor.report or {}).get("agent")), "starts": sensor.desired_id is None,
           "add": [], "change": [], "remove": [], "keep": [], "cannot": []}
    current = sensor.desired.manifest if sensor.desired_id else None
    files = _takes_files(sensor)
    if current is None:  # Enrolled to start with nothing: it gets what a new agent gets.
        manifest = deploykit._manifest(client, sensor.site_id, sensor.pk, endpoint=files, group=sensor.group)
        out["add"] = [_named(row) for row in manifest["placements"]]
        return out, manifest
    here = [item for item in items if item.get("surface", "network") == "network" or onboarding.goes_on(item, sensor.pk, sensor.group)]
    wanted = {item["id"] for item in here}
    manifest = json.loads(json.dumps(current))
    protocols = {row["id"]: row["protocol"] for row in manifest["listeners"]}
    web = next((key for key, protocol in protocols.items() if protocol in ("http", "https")), None)
    folder = next((key for key, protocol in protocols.items() if protocol == "file"), None)

    for row in current["placements"]:
        if row["id"] in wanted:
            continue
        if row["id"] in planned:
            out["remove"].append(_named(row))
            manifest = _without(manifest, row["id"])
        else:
            out["keep"].append(_named(row))

    for item in here:
        network = item.get("surface", "network") == "network"
        title = {"id": item["id"], "title": item["title"], "where": item["path"] if network else f"{item['filename']} ({item['location']})"}
        old = next((row for row in manifest["placements"] if row["id"] == item["id"]), None)
        listener = old["listener"] if old else web if network else folder
        listeners = manifest["listeners"]
        if network and listener is None:
            out["cannot"].append({**title, "why": "The agent serves no web decoy to put it on"})
            continue
        if not network and listener is None:
            if not files:
                out["cannot"].append({**title, "why": "This sensor places no files"})
                continue
            listener, listeners = deploykit.ENDPOINT, [*listeners, {"id": deploykit.ENDPOINT, "protocol": "file", "port": None}]
        if network:
            want = {"id": item["id"], "listener": listener, "asset": item["id"], "title": item["title"],
                    "audience": item["audience"], "owner": deploykit._owner(client), "path": item["path"]}
        else:
            want = deploykit._file_placement(client, item, listener)
        words = breadcrumbs.text_for(client.pk, item, sensor.pk)
        differs = _differences(old, manifest["assets"].get(old["asset"], ""), want, words, _hidden(item)) if old else []
        if old and not differs:
            continue
        # The rest of what stands there (a validity window, a repeat answer) is the agent's own and stays.
        row = {**{key: value for key, value in (old or {}).items() if key not in FIELDS}, **want}
        others = [p for p in manifest["placements"] if p["id"] != item["id"]]
        if any(item["id"] in (p["asset"], p.get("repeat_asset")) for p in others):
            out["cannot"].append({**title, "why": "The agent uses a text of this name for a decoy of its own"})
            continue
        placements = [row if p["id"] == item["id"] else p for p in manifest["placements"]] if old else [*manifest["placements"], row]
        try:
            manifest = _tidy(services.validate_manifest({**manifest, "listeners": listeners, "placements": placements,
                                                         "assets": {**manifest["assets"], item["id"]: words}}), current)
        except ValueError:
            out["cannot"].append({**title, "why": "The agent has a decoy of its own at that place, or no room for another"})
            continue
        folder = folder if network else listener
        out["change" if old else "add"].append({**title, "differs": differs} if old else title)

    if not (out["add"] or out["change"] or out["remove"]):
        return out, None
    try:
        return out, services.validate_manifest(manifest)
    except ValueError:
        return {**out, "add": [], "change": [], "remove": [],
                "cannot": [{"id": "", "title": "The whole plan", "where": "", "why": "The agent's own manifest leaves no way to apply it: edit it under Operations"}]}, None


def _without(manifest, item_id) -> dict:
    """`manifest` without a placement, the text only it used and the exceptions made for it."""
    gone = next(row for row in manifest["placements"] if row["id"] == item_id)
    placements = [row for row in manifest["placements"] if row["id"] != item_id]
    used = {asset for row in placements for asset in (row["asset"], row.get("repeat_asset")) if asset}
    return {**manifest, "placements": placements,
            "assets": {key: text for key, text in manifest["assets"].items() if key in used or key not in (gone["asset"], gone.get("repeat_asset"))},
            "exceptions": [row for row in manifest.get("exceptions", []) if row["placement"] != item_id]}


def _tidy(manifest, before) -> dict:
    """`manifest` without the texts nothing uses any more, of those the agent had in use before."""
    def used(of):
        return {asset for row in of["placements"] for asset in (row["asset"], row.get("repeat_asset")) if asset}
    gone = used(before) - used(manifest)
    return {**manifest, "assets": {key: text for key, text in manifest["assets"].items() if key not in gone}}


def preview(client) -> dict:
    """What applying the client's plan would do, per sensor: {plan, saved, sensors}."""
    items, planned = onboarding.plan_for(client), planned_ids(client)
    return {"plan": plan_digest(items), "saved": client.plan is not None,
            "sensors": [compare(sensor, client, items, planned)[0] for sensor in sensors(client)]}


@quiet.together()
def apply(actor, client, plan: str, wanted: dict[str, int]) -> dict:
    """Apply the plan to the sensors `wanted` ({name: the generation the preview showed}): {applied, left}. Each under
    its own row lock; one that changed since is left with why. Changed when the plan itself is another. Audited."""
    items, planned = onboarding.plan_for(client), planned_ids(client)
    if plan_digest(items) != plan:
        raise Changed("The plan was changed since you looked. Look at what it would do now")
    label, applied, left = tenancy._label(actor), [], []
    there = set(sensors(client).filter(pk__in=list(wanted)).values_list("pk", flat=True))
    for name, generation in wanted.items():
        if name not in there:
            left.append({"sensor": name, "why": "This client has no such agent"})
            continue
        with transaction.atomic():
            sensor = Sensor.objects.select_for_update().get(pk=name)
            if sensor.generation != generation or sensor.retired:
                left.append({"sensor": name, "why": "It was changed since you looked"})
                continue
            found, manifest = compare(sensor, client, items, planned)
            if manifest is None:
                left.append({"sensor": name, "why": "Nothing to change"})
                continue
            services.change(name, "apply", label, manifest=manifest, expected=generation)
            audit.record(label, "client.plan.apply", client=client, target_type="sensor", target_id=name,
                         detail={key: [row["id"] for row in found[key]] for key in ("add", "change", "remove", "cannot")})
            applied.append(name)
    return {"applied": applied, "left": left}
