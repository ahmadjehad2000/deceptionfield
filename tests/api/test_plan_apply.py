"""An edited plan reaches the agents that already run only when an admin applies it (C2): what it would do is shown per
agent, what is the agent's own is kept and named, and nothing changes without that press."""
import pytest

from deceptionfield import breadcrumbs, services
from deceptionfield.models import AuditEvent, Client, Sensor
from test_aimed_bait import add, enrol
from test_breadcrumbs import http_as

pytestmark = pytest.mark.django_db
API = "/api/v1"
WHERE = f"{API}/clients/a/plan/agents"


def look(http):
    answer = http.get(WHERE)
    assert answer.status_code == 200, answer.content
    return answer.json()


def row(http, name):
    return next(r for r in look(http)["sensors"] if r["sensor"] == name)


def press(http, seen, *names):
    body = {"plan": seen["plan"], "sensors": [{"sensor": r["sensor"], "generation": r["generation"]} for r in seen["sensors"] if r["sensor"] in names]}
    return http.post(WHERE, body, content_type="application/json")


def save(http, change):
    items = [i for i in (change(dict(item)) for item in http.get(f"{API}/clients/a/plan").json()["items"]) if i]
    answer = http.put(f"{API}/clients/a/plan", {"items": items}, content_type="application/json")
    assert answer.status_code == 200, answer.content


def report(name):
    """What the agent's first sync says of it: that it places files."""
    Sensor.objects.filter(pk=name).update(report={"agent": {"capabilities": ["http", "file-decoy"]}})


def ids(rows):
    return sorted(r["id"] for r in rows)


def test_a_changed_plan_is_shown_and_applied_to_the_agents_picked(tenants):
    boss = http_as(tenants.users["boss"])
    for name in ("web-01", "web-02"):
        enrol(tenants, name)
        report(name)
    assert all(not (r["add"] or r["change"] or r["remove"]) for r in look(boss)["sensors"] if r["sensor"].startswith("web-"))

    def edited(item):
        if item["id"] == "vpn-access":
            return None  # Taken out.
        if item["id"] == "env-file":
            item["text"] = "APP_ENV=staging"
        if item["id"] == "server-inventory":
            item["filename"] = "Servers.txt"
        return item
    save(boss, edited)
    save(boss, lambda i: i if i["id"] != "git-config" else {**i, "id": "svn-config", "title": "Subversion", "path": "/.svn/entries"})
    before = Sensor.objects.get(pk="web-01")
    seen = look(boss)
    found = next(r for r in seen["sensors"] if r["sensor"] == "web-01")
    assert (ids(found["add"]), ids(found["change"]), ids(found["remove"]), found["keep"], found["cannot"]) == (
        ["svn-config"], ["env-file", "server-inventory"], ["git-config", "vpn-access"], [], [])
    env = next(r for r in found["change"] if r["id"] == "env-file")["differs"]
    assert [d["name"] for d in env] == ["Text"] and env[0]["after"] == "APP_ENV=staging" and "APP_ENV=production" in env[0]["before"]
    # Looking and saving change no agent.
    assert Sensor.objects.get(pk="web-01").desired_id == before.desired_id

    assert press(boss, seen, "web-01").json() == {"applied": ["web-01"], "left": []}
    manifest = Sensor.objects.get(pk="web-01").desired.manifest
    placed = {p["id"]: p for p in manifest["placements"]}
    assert "vpn-access" not in placed and "git-config" not in placed and "vpn-access" not in manifest["assets"]
    assert manifest["assets"]["env-file"] == "APP_ENV=staging" and placed["server-inventory"]["file_name"] == "Servers.txt"
    assert not (row(boss, "web-01")["add"] or row(boss, "web-01")["change"] or row(boss, "web-01")["remove"])
    assert row(boss, "web-02")["change"]  # Not picked, not touched.
    event = AuditEvent.objects.get(action="client.plan.apply")
    assert (event.actor, event.target_id, event.client_id) == ("boss", "web-01", "a")
    assert sorted(event.detail["remove"]) == ["git-config", "vpn-access"] and "APP_ENV" not in str(event.detail)


def test_what_is_the_agents_own_stays_and_is_named(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    report("web-01")
    sensor = Sensor.objects.get(pk="web-01")
    now = sensor.desired.manifest
    services.change("web-01", "apply", "ana", manifest=services.validate_manifest({
        **now, "assets": {**now["assets"], "own": "Only here", "env-file": "Edited by hand on this agent"},
        "listeners": [*now["listeners"], {"id": "db", "protocol": "mysql", "port": 3306}],
        "placements": [*now["placements"], {"id": "own", "listener": "web", "asset": "own", "title": "Its own page", "audience": "public",
                                            "owner": "Ops", "path": "/own"}]}))
    save(boss, lambda i: i if i["id"] != "vpn-access" else {**i, "path": "/own", "title": "Moved"})
    seen = look(boss)
    found = next(r for r in seen["sensors"] if r["sensor"] == "web-01")
    assert ids(found["keep"]) == ["own"]
    # What somebody wrote on the agent is shown before it is replaced.
    assert next(r for r in found["change"] if r["id"] == "env-file")["differs"][0]["before"] == "Edited by hand on this agent"
    assert ids(found["cannot"]) == ["vpn-access"] and "of its own" in found["cannot"][0]["why"]
    assert press(boss, seen, "web-01").json()["applied"] == ["web-01"]
    manifest = Sensor.objects.get(pk="web-01").desired.manifest
    placed = {p["id"]: p for p in manifest["placements"]}
    assert placed["own"]["path"] == "/own" and manifest["assets"]["own"] == "Only here" and placed["vpn-access"]["path"] == "/it/vpn-access"
    assert {row["id"] for row in manifest["listeners"]} >= {"web", "db", "endpoint"}


def test_a_breadcrumb_keeps_its_password_and_is_never_shown(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    report("web-01")
    item = add(boss)["item"]["id"]
    secret = breadcrumbs.password("a", item, "web-01")
    assert secret in Sensor.objects.get(pk="web-01").desired.manifest["assets"][item]
    assert not row(boss, "web-01")["change"]
    Client.objects.filter(pk="a").update(name="Another name")  # Changes the owner of every item.
    seen = look(boss)
    assert ids(next(r for r in seen["sensors"] if r["sensor"] == "web-01")["change"]) and secret not in str(seen)
    press(boss, seen, "web-01")
    assert secret in Sensor.objects.get(pk="web-01").desired.manifest["assets"][item]


def test_agents_that_differ_from_the_usual(tenants):
    """One that serves nothing yet gets what a new agent gets; a Docker sensor gets no files, and says so."""
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "bare-01", start="nothing")
    report("bare-01")
    docker = boss.post(f"{API}/clients/a/deployment", {"site": "a1"}, content_type="application/json").json()["sensor"]
    bare, container = row(boss, "bare-01"), row(boss, docker)
    assert bare["starts"] and "server-inventory" in ids(bare["add"])
    assert not container["agent"] and ids(container["cannot"]) == ["server-inventory", "service-accounts"]
    seen = look(boss)
    assert press(boss, seen, "bare-01", docker).json() == {"applied": ["bare-01"], "left": [{"sensor": docker, "why": "Nothing to change"}]}
    assert Sensor.objects.get(pk="bare-01").desired.manifest["placements"]


def test_only_what_was_shown_is_applied_and_only_by_an_admin(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    save(boss, lambda i: i if i["id"] != "env-file" else {**i, "text": "one"})
    seen = look(boss)
    save(boss, lambda i: i if i["id"] != "env-file" else {**i, "text": "two"})
    stale = press(boss, seen, "web-01")
    assert stale.status_code == 409 and "plan was changed" in stale.json()["detail"]
    seen = look(boss)
    Sensor.objects.filter(pk="web-01").update(generation=99)
    assert press(boss, seen, "web-01").json() == {"applied": [], "left": [{"sensor": "web-01", "why": "It was changed since you looked"}]}
    other = {"plan": seen["plan"], "sensors": [{"sensor": "sb1", "generation": 1}]}  # Another client's.
    assert boss.post(WHERE, other, content_type="application/json").json()["left"] == [{"sensor": "sb1", "why": "This client has no such agent"}]
    assert http_as(tenants.users["admin_a"]).get(WHERE).status_code == 200
    for name, status in (("viewer_a", 403), ("analyst", 403), ("member_b", 404)):
        assert http_as(tenants.users[name]).get(WHERE).status_code == status
        assert press(http_as(tenants.users[name]), seen, "web-01").status_code == status
