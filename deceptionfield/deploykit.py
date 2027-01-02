"""Deploy a client's decoy plan to a new network sensor and report whether anything has reached it.

The raw sensor key exists only in the returned kit: it is never logged, audited or stored.
"""
import json
import secrets
import shlex
from ipaddress import ip_address
from urllib.parse import urlsplit

from django.db import transaction

from . import audit, breadcrumbs, onboarding, quiet, services, tenancy
from . import config as install
from .models import NO_VISIT, Finding, Observation, Organization, Sensor, Site

PORT = 18721
IMAGE = "ghcr.io/ahmadjehad2000/deceptionfield:0.2.8-hf"
DEPLOYED = "Already deployed; send replace=true to issue a new key"
SENSOR_TAKEN = "Sensor name is not available"
SERVES_NOTHING = ("The sensor is retired or has nothing applied, so a new key would serve nothing; "
                  "apply or roll back a revision first")


FILE_DECOY = "file-decoy"  # The agent capability that unlocks file listeners and placements.
ENDPOINT = "endpoint"  # The id of the file listener that carries a plan's endpoint items.


def _owner(client):
    return client.name[:120] or client.slug


def _endpoint_part(client, items, sensor_name, group="agent"):
    """The file listener, placements and assets for a plan's endpoint items on `sensor_name`, an agent of `group`;
    empty when none goes there (onboarding.goes_on). A breadcrumb's text gets that sensor's own password
    (breadcrumbs.text_for)."""
    items = [item for item in onboarding.endpoint_items(items) if onboarding.goes_on(item, sensor_name, group)]
    if not items:
        return {"assets": {}, "listeners": [], "placements": []}
    return {"assets": {item["id"]: breadcrumbs.text_for(client.pk, item, sensor_name) for item in items},
            "listeners": [{"id": ENDPOINT, "protocol": "file", "port": None}],
            "placements": [_file_placement(client, item, ENDPOINT) for item in items]}


def _file_placement(client, item, listener):
    return {"id": item["id"], "listener": listener, "asset": item["id"], "title": item["title"],
            "audience": item["audience"], "owner": _owner(client), "file_name": item["filename"],
            "file_location": item["location"], **({"edit": item["edit"]} if item.get("edit") else {}),
            **({"accounts": item["accounts"]} if item.get("accounts") else {})}


def _manifest(client, site_name, sensor_name, port: int = PORT, endpoint: bool = False, *,
              group: str = "agent"):
    """The plan as a manifest. Endpoint items are placed only with `endpoint`, for an agent with `file-decoy`."""
    items = onboarding.plan_for(client)
    network = onboarding.network_items(items)
    extra = _endpoint_part(client, items if endpoint else [], sensor_name, group)
    # The model directly, not a YAML round trip: YAML rejects or folds some characters a plan may hold.
    return services.validate_manifest({
        "schema_version": 1, "site": site_name, "sensor": sensor_name,
        "assets": {**{item["id"]: item["text"] for item in network}, **extra["assets"]},
        "listeners": [{"id": "web", "protocol": "http", "port": port, "peer_topology": "direct"},
                      *extra["listeners"]],
        "placements": [*({"id": item["id"], "listener": "web", "asset": item["id"], "title": item["title"],
                          "audience": item["audience"], "owner": _owner(client), "path": item["path"]}
                         for item in network), *extra["placements"]],
    })


def endpoint_pending(sensor):
    """Whether this sensor may still get the plan's endpoint items: once per sensor, so after they have been placed
    (Sensor.endpoint_placement) an operator's rollback stands. Reads the row only."""
    return sensor.endpoint_placement == "none" and sensor.desired_id is not None and not sensor.retired


def _endpoint_due(sensor):
    """The endpoint part to add to this sensor, or None. Reads only: callers decide whether to lock first."""
    if not endpoint_pending(sensor):
        return None
    client = sensor.site.client
    extra = _endpoint_part(client, onboarding.plan_for(client), sensor.pk, sensor.group)
    return extra if extra["placements"] else None


def place_endpoint_items(name):
    """Add the plan's endpoint items to an enrolled agent that has started to advertise `file-decoy`.

    The cheap checks run first without a lock, so a sync with nothing to add never waits on the sensor row; they
    are repeated under the lock. The current manifest is kept and the endpoint part added to it, so a hand-edited
    network manifest survives. services.change marks the sensor `placed` in the same locked transaction. Returns the
    sensor as it now is; unchanged when there is nothing to add, the parts collide, or the change is refused.
    """
    if _endpoint_due(Sensor.objects.get(pk=name)) is None:
        return Sensor.objects.get(pk=name)
    with transaction.atomic():
        # The bare row: a joined `desired` read while waiting could come back stale or null. Relations load after.
        sensor = Sensor.objects.select_for_update().get(pk=name)
        extra = _endpoint_due(sensor)
        if extra is None:
            return sensor
        current = sensor.desired.manifest
        try:
            if set(extra["assets"]) & set(current["assets"]):
                raise ValueError("asset ids collide")
            manifest = services.validate_manifest({
                **current, "assets": {**current["assets"], **extra["assets"]},
                "listeners": [*current["listeners"], *extra["listeners"]],
                "placements": [*current["placements"], *extra["placements"]]})
            with transaction.atomic():
                return services.change(name, "apply", "agent", manifest=manifest, expected=sensor.generation)
        except ValueError:
            # A hand-edited manifest that already uses these ids, or a refused change: the sync carries on as is.
            return sensor


def _files(manifest):
    return [row["id"] for row in manifest["listeners"] if row["protocol"] == "file"]


def _put(sensor, client, item, actor) -> bool:
    """Add an endpoint item to one locked sensor's manifest; False when the sensor cannot take it: its manifest already
    uses the id, it refuses the change, or, for an item that names no agents, it never placed the plan's files or an
    operator took its file listener away. An item aimed at a sensor gets the file listener it needs, and a sensor that
    serves nothing yet (enrolled to start empty) its first manifest."""
    aimed = onboarding.aimed(item)
    if sensor.retired or not aimed and (sensor.desired_id is None or sensor.endpoint_placement != "placed"):
        return False
    current = sensor.desired.manifest if sensor.desired_id else {
        "schema_version": 1, "site": sensor.site_id, "sensor": sensor.pk, "assets": {}, "listeners": [], "placements": []}
    files = _files(current)
    if item["id"] in current["assets"] or any(row["id"] == item["id"] for row in current["placements"]) \
            or not files and not aimed:
        return False
    listeners = current["listeners"]
    if not files:
        files = [ENDPOINT]
        listeners = [*listeners, {"id": ENDPOINT, "protocol": "file", "port": None}]
    try:
        manifest = services.validate_manifest({
            **current, "assets": {**current["assets"], item["id"]: breadcrumbs.text_for(client.pk, item, sensor.pk)},
            "listeners": listeners, "placements": [*current["placements"], _file_placement(client, item, files[0])]})
        with transaction.atomic():
            services.change(sensor.pk, "apply", actor, manifest=manifest, expected=sensor.generation)
    except ValueError:
        return False
    return True


def _take(sensor, item_id, actor) -> bool:
    """Take the file placement `item_id` and its asset out of one locked sensor's manifest, however it got there;
    False when it has none or refuses the change."""
    if sensor.retired or sensor.desired_id is None:
        return False
    current = sensor.desired.manifest
    files = _files(current)
    if not any(row["id"] == item_id and row["listener"] in files for row in current["placements"]):
        return False
    placements = [row for row in current["placements"] if row["id"] != item_id]
    used = {asset for row in placements for asset in (row["asset"], row.get("repeat_asset")) if asset}
    try:
        manifest = services.validate_manifest({
            **current, "placements": placements,
            "assets": {key: text for key, text in current["assets"].items() if key != item_id or key in used},
            "exceptions": [row for row in current.get("exceptions", []) if row["placement"] != item_id]})
        with transaction.atomic():
            services.change(sensor.pk, "apply", actor, manifest=manifest, expected=sensor.generation)
    except ValueError:
        return False
    return True


def _each(client, act, only=None):
    """`act(sensor)` of every live sensor of the client under its row lock; the names of those it returned True for."""
    rows = Sensor.objects.filter(site__client=client, retired=False).exclude(credential__startswith="!")
    names = rows.order_by("pk").values_list("pk", flat=True) if only is None else only
    done = []
    with quiet.together():
        for name in list(names):
            with transaction.atomic():
                if act(Sensor.objects.select_for_update().get(pk=name)):
                    done.append(name)
    return done


def place_item(client, item, actor):
    """Add one endpoint plan item to the client's agents it goes on (onboarding.goes_on). One that names no agents goes
    to those that placed the plan's files already (Sensor.endpoint_placement) and still have a file listener:
    place_endpoint_items runs once per sensor, so an item added to the plan later would never reach them, and a sensor
    still at `none` gets it with the rest of the plan. One that names agents goes to exactly those. Returns the names
    of the sensors that got the item."""
    return _each(client, lambda sensor: onboarding.goes_on(item, sensor.pk, sensor.group)
                 and _put(sensor, client, item, actor))


def withdraw_item(client, item_id, actor):
    """Take the file placement `item_id` and its asset out of the desired manifest of every live sensor of the
    client that has it, however it got there, so the agents remove the file. A sensor that refuses the change is
    skipped. Returns the names of the sensors changed."""
    return _each(client, lambda sensor: _take(sensor, item_id, actor))


def _has(sensor, item_id):
    return bool(sensor.desired_id) and any(row["id"] == item_id for row in sensor.desired.manifest["placements"])


@quiet.together()
def settle(client, item, actor, only=None):
    """Bring the client's agents in line with where `item` now goes, and whose profiles it goes in: placed where it is
    missing, taken off where it no longer belongs, put back where its placement changed. {placed, withdrawn}."""
    want = _file_placement(client, item, ENDPOINT).get("accounts")
    withdrawn = _each(client, lambda sensor: _has(sensor, item["id"]) and (
        not onboarding.goes_on(item, sensor.pk, sensor.group)
        or next(row for row in sensor.desired.manifest["placements"] if row["id"] == item["id"]).get("accounts") != want)
        and _take(sensor, item["id"], actor), only)
    placed = _each(client, lambda sensor: not _has(sensor, item["id"])
                   and onboarding.goes_on(item, sensor.pk, sensor.group) and _put(sensor, client, item, actor), only)
    return {"placed": placed, "withdrawn": [name for name in withdrawn if name not in placed]}


@quiet.together()
def set_group(actor, sensor, group):
    """Move a sensor to `group` and settle the plan's items that go on a group; {placed, withdrawn} item ids."""
    label = tenancy._label(actor)
    with transaction.atomic():
        locked = Sensor.objects.select_for_update().select_related("site__client").get(pk=sensor.pk)
        before, locked.group = locked.group, group
        locked.save(update_fields=["group"])
        audit.record(label, "sensor.group", client=locked.site.client, target_type="sensor", target_id=locked.pk,
                     detail={"group": group, "previous": before})
    out = {"placed": [], "withdrawn": []}
    for item in onboarding.endpoint_items(onboarding.plan_for(locked.site.client)):
        if item.get("groups"):
            moved = settle(locked.site.client, item, label, only=[locked.pk])
            for key in out:
                out[key] += [item["id"]] if moved[key] else []
    return out


def _loopback(url):
    host = urlsplit(url).hostname or ""
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _kit(sensor, token, manager_url):
    name = sensor.name
    # A JSON string is also a valid TOML basic string.
    config = "".join(f"{key} = {json.dumps(value)}\n" for key, value in (
        ("manager", manager_url), ("bind", "0.0.0.0"), ("credential_file", "sensor.key"),
        ("spool", "events.sqlite3")))
    image = shlex.quote(install.value("sensor_image") or IMAGE)  # A host value is not checked as the console's is.
    # A bridge container cannot reach a manager on the host's loopback address. Host networking is Linux only.
    network = "--network host" if _loopback(manager_url) else f"-p {PORT}:{PORT}"
    # The sensor runs as uid 10001, so hand it the directory through a one-off root container (no sudo needed).
    command = (f'docker run --rm --user 0 --entrypoint sh -v "$PWD/sensor:/s" {image} '
               "-c 'chown -R 10001:10001 /s && chmod 700 /s && chmod 600 /s/sensor.key' && "
               f"docker run -d --name df-{name} --restart unless-stopped "
               f'{network} -v "$PWD/sensor:/sensor" {image} --config /sensor/sensor.toml sensor')
    # What the sensor really serves: after a key replacement the applied plan may be older than the saved one.
    placements = sensor.desired.manifest["placements"]
    placements = [item for item in placements if item.get("path")]
    first = next((item for item in placements if item["audience"] == "restricted"), next(iter(placements), None))
    return {"site": sensor.site_id, "sensor": name, "files": {"sensor.toml": config, "sensor.key": token},
            "command": command, "try_path": first["path"] if first else "/"}


def deploy(actor, client_slug, site, manager_url, replace=False):
    """Create site, sensor and first revision, or with `replace` issue a new key for the existing sensor."""
    from .enrollment import site_name as _site_name
    site_name = _site_name(client_slug, site, reserve=len("-net"))
    sensor_name = f"{site_name}-net"
    # The sensor name is the longer of the two and has the same 50 character column.
    if len(sensor_name) > tenancy.SLUG_MAX:
        raise ValueError(f"Site name is too long: {sensor_name} exceeds {tenancy.SLUG_MAX} characters")
    label = tenancy._label(actor)
    with transaction.atomic():
        # Serializes deployments, so a repeated request sees the first one's sensor.
        Organization.objects.select_for_update().get(pk=tenancy._organization().pk)
        client = tenancy._authorized_client(actor, client_slug)
        existing = Site.objects.filter(pk=site_name).first()
        if existing is None:
            tenancy.create_site(actor, client.slug, site_name)
        elif existing.client_id != client.slug:
            raise ValueError(tenancy.SITE_TAKEN)
        sensor = Sensor.objects.select_for_update().filter(pk=sensor_name).first()
        if sensor is None:
            action = "sensor.enroll"
            token = services.enroll(site_name, sensor_name, "default")
            sensor = services.change(sensor_name, "apply", label,
                                     manifest=_manifest(client, site_name, sensor_name))
        else:
            # Never touch the key of a sensor that was enrolled somewhere else under this name.
            if sensor.site_id != site_name:
                raise ValueError(SENSOR_TAKEN)
            if sensor.retired or sensor.desired is None:
                raise ValueError(SERVES_NOTHING)
            if not replace:
                raise ValueError(DEPLOYED)
            action = "sensor.rotate"
            token = secrets.token_urlsafe(32)
            sensor.credential = services.digest(token)
            sensor.save(update_fields=["credential"])
        audit.record(label, action, client=client, target_type="sensor", target_id=sensor_name,
                     detail={"site": site_name})
        return _kit(sensor, token, manager_url.rstrip("/"))


def trip_test(client, since):
    """The first observation any of the client's live sensors has delivered since `since`.

    Retired sensors never count: the synthetic canary-token sensors and legacy-import sensors are retired, and a
    canary hit or an imported record is not a trip of the deployed sensor."""
    seen = Observation.objects.filter(sensor__site__client=client, sensor__retired=False, ingested__gte=since).exclude(
        NO_VISIT).order_by("ingested", "pk").first()
    if seen is None:
        return {"status": "waiting", "sensor": None, "observed": None, "finding_id": None}
    return {"status": "passed", "sensor": seen.sensor_id, "observed": seen.observed,
            "finding_id": Finding.objects.filter(evidence=seen).values_list("pk", flat=True).first()}
