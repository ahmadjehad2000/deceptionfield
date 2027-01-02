"""Who is behind an incident (driver.py): an AI agent reads what lies in a decoy and uses it at once; a person takes their
time; a scanner does not read."""
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import capture, driver, export, services, trails
from deceptionfield.models import Client, Delivery, Finding, Incident, Observation, Sensor
from test_breadcrumbs import http_as
from test_reach import API, machine, touch

pytestmark = pytest.mark.django_db
TELNET, SSH = {"id": "shell", "protocol": "telnet", "port": 23}, {"id": "ssh", "protocol": "ssh", "port": 22}
MYSQL, WEB = {"id": "db", "protocol": "mysql", "port": 3306}, {"id": "web", "protocol": "http", "port": 8080}
NOW = timezone.now()


def told(**facts):
    return {"v": 2, "stream": {**capture.stream(b"", 10, 1)["stream"], "duration_ms": facts.pop("lasted", 0), "facts": facts}}


def after(seconds):
    return NOW + timedelta(seconds=seconds)


def used(sensor, listener, seconds, slot=0, **facts):
    """A sign-in somewhere with the password that lies in `listener` on `sensor`."""
    return after(seconds), "db-01", "db", {**told(**facts), "credential": {"match": trails.label(sensor, listener, slot)}}


def kinds(rows, did=()):
    return [kind for kind, *_ in driver.weigh(rows, did)]


def verdict(rows, did=()):
    return driver.verdict(kinds(rows, did))


def test_a_trail_followed_at_once_is_very_likely_an_agents():
    rows = [(after(0), "app-01", "shell", told(typed="whole lines")), used("app-01", "shell", 9)]
    assert verdict(rows) == "very-likely"
    (_, what, _), *_ = [s for s in driver.weigh(rows) if s[0] == "understood"]
    assert what == "Used on db (db-01) a password they read in shell (app-01), 9 s after they came to it"


def test_a_person_who_takes_their_time_is_somebody_who_thinks():
    """Ten minutes in the shell, typed by hand, then the password: nothing says machine."""
    rows = [(after(600), "app-01", "shell", told(lasted=600_000, typed="by hand")), used("app-01", "shell", 700)]
    assert verdict(rows) == "thinking"


def test_a_session_that_goes_on_is_counted_from_its_start():
    """The first decoy tells of its visitor when they leave, which can be after they used what they read."""
    rows = [used("app-01", "shell", 60), (after(300), "app-01", "shell", told(lasted=250_000))]
    assert kinds(rows) == ["understood", "pace"]
    rows = [used("app-01", "shell", 200), (after(300), "app-01", "shell", told(lasted=300_000))]
    assert kinds(rows) == ["understood"]


def test_who_comes_back_to_look_again_is_as_quick_as_the_last_time():
    rows = [(after(0), "app-01", "shell", told()), (after(3600), "app-01", "shell", told()), used("app-01", "shell", 3608)]
    assert verdict(rows) == "very-likely"


def test_many_steps_in_a_row_are_a_pace_of_their_own():
    rows = [(after(0), "a", "shell", told())]
    for n, to in enumerate(("b", "c", "d")):
        at = after(100 * (n + 1))
        rows += [(at, to, "shell", {**told(), "credential": {"match": trails.label("abc"[n], "shell", 0)}})]
    assert kinds(rows) == ["understood"] * 3 + ["pace"] or sorted(kinds(rows)) == ["pace"] + ["understood"] * 3
    assert verdict(rows[:3]) == "thinking"


@pytest.mark.parametrize("text,known", [("norma/0.4", True), ("artex-pentest/1.0", True), ("Mozilla/5.0 (spa-api-recon spider)", True), ("pentest-probe-i18825A/1.0", True),
                                        ("BBA/0.2 (+authorized research)", True), ("ARIA-X", True), ("curl/8.5.0", False), ("python-requests/2.32", False),
                                        ("Mozilla/5.0 (X11; Linux) Artexa Browser", False), ("normal/1", False), ("Nmap Scripting Engine", False)])
def test_known_names(text, known):
    assert (driver.named(told(user_agent=text)) is not None) is known
    assert driver.verdict(kinds([(after(0), "a", "web", told(user_agent=text))])) == ("likely" if known else "none")


def test_every_name_says_where_it_comes_from():
    import json
    from pathlib import Path
    rows = json.loads((Path(driver.__file__).parent / "data" / "ai_attackers.json").read_text("utf-8"))["names"]
    assert all(row["source"].startswith("https://") and row["read"] and row["in"] in ("agent", "path") for row in rows)


def test_a_scanner_understands_nothing():
    """Many programs on many decoys, and a browser that is none: noisy, and no agent."""
    rows = [(after(n), "a", listener, told(user_agent=agent, tls_grease="no")) for n, (listener, agent) in enumerate(
        (("web", "Mozilla/5.0 Chrome/131.0.0.0"), ("kube", "Go-http-client/1.1"), ("es", "zgrab/0.x"), ("docker", "masscan/1.3")))]
    assert kinds(rows) == ["weak", "weak"] and verdict(rows) == "none"


def test_a_browser_that_greets_as_one_is_not_disguised():
    chrome = "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"
    http = lambda grease, agent=chrome: {"v": 2, "http": {"headers": {"user-agent": agent}, "tls": {"fp": "0" * 16, "grease": grease}}}  # noqa: E731
    assert driver.disguised(http(False)) and not driver.disguised(http(True))
    assert not driver.disguised(http(False, "Mozilla/5.0 Firefox/140.0")) and not driver.disguised(http(False, "curl/8.5"))
    assert not driver.disguised({"v": 2, "http": {"headers": {"user-agent": chrome}}})  # Nobody saw it greet.


def test_reading_without_an_end_is_a_weak_sign():
    page = lambda s, n: (after(s), "a", "web", {"v": 2, "http": {"pages": n, "headers": {"user-agent": "x"}}})  # noqa: E731
    assert kinds([page(0, 1), page(60, 60), page(120, 60)]) == ["weak"] and kinds([page(0, 60), page(4000, 60)]) == []


def test_an_ai_bait_shows_that_somebody_understood():
    assert verdict([], [(after(0), "ai-decoy-tool-called")]) == "thinking"
    assert verdict([(after(1), "a", "web", told(user_agent="norma/0.4"))], [(after(0), "ai-canary-followed")]) == "very-likely"


def test_the_order_of_verdicts():
    assert driver.verdict([]) == "none" and driver.verdict(["weak", "weak"]) == "none" and driver.verdict(["pace"]) == "none"
    assert driver.verdict(["understood", "weak"]) == "likely" and driver.verdict(["name"]) == "likely"


@pytest.fixture
def site(tenants):
    Sensor.objects.all().update(retired=True)
    Client.objects.filter(pk="a").update(trails=True, trails_since=NOW)
    trails.forget()
    return machine("app-01", ["10.0.0.5"], [TELNET]), machine("db-01", ["10.0.0.6"], [MYSQL, WEB])


def sign_in(sensor, listener, user, password, at, peer="10.0.0.99", **facts):
    return touch(sensor, listener, peer=peer, at=at, v=2, **{"stream": told(**facts)["stream"]},
                 credential={"method": {"shell": "telnet", "db": "mysql"}[listener], "username": user, **capture.password(password), "password": password})


def test_the_incident_says_who_is_behind_it(site, tenants):
    app, db = site
    now = timezone.now()
    sign_in(app, "shell", "root", "admin123", now - timedelta(seconds=40), lasted=2000, typed="whole lines")
    incident = Incident.objects.get(source="10.0.0.99")
    assert incident.driver["verdict"] == "none" and [s["kind"] for s in incident.driver["signs"]] == ["weak"]
    sign_in(db, "db", trails.user("a", "app-01", "shell", 0), trails.password("a", "app-01", "shell", 0), now - timedelta(seconds=30))
    incident.refresh_from_db()
    assert incident.driver["verdict"] == "very-likely" and incident.severity == "critical"
    boss = http_as(tenants.users["boss"])
    shown = boss.get(f"{API}/incidents/{incident.pk}").json()
    shown = shown.get("incident", shown)["driver"]
    assert shown["verdict"] == "very-likely" and shown["text"] == "Very likely an AI agent"
    assert [s["kind"] for s in shown["signs"]].count("understood") == 1 and trails.password("a", "app-01", "shell", 0) not in str(shown)
    assert driver.line(incident).startswith("Very likely an AI agent. Used on db (db-01) a password they read in shell (app-01)")
    listed = lambda query: [i["id"] for i in boss.get(f"{API}/incidents?{query}").json()["items"]]  # noqa: E731
    assert listed("behind=ai") == [incident.pk] and len(listed("")) > 1
    assert boss.get(f"{API}/incidents/matching?behind=ai").json()["count"] == 1
    # It does not fall when the next visit says nothing.
    sign_in(db, "db", "root", "admin123", now - timedelta(seconds=5))
    incident.refresh_from_db()
    assert incident.driver["verdict"] == "very-likely"


def test_an_incident_of_little_weight_is_raised_once_it_is_very_likely(site):
    """Nobody should sleep through an agent at work because its first touch was a small one."""
    _, db = site
    obs = touch(db, "db", peer="10.0.0.77", v=2, stream=told(user_agent="norma/0.4")["stream"])
    services.Finding.objects.filter(evidence=obs).delete()
    incident = Incident.objects.filter(source="10.0.0.77").first() or Incident.objects.create(
        client_id="a", site_id="a1", source_kind="peer", source="10.0.0.77", severity="low", opened=NOW, last_seen=NOW)
    Incident.objects.filter(pk=incident.pk).update(severity="medium")
    incident.refresh_from_db()
    finding = Finding(evidence=obs, rule="ai-canary-followed", title="x", reason="x", severity="medium", incident=incident)
    finding.save()
    risen = driver.look([finding])
    incident.refresh_from_db()
    assert risen == [incident] and incident.driver["verdict"] == "very-likely" and incident.severity == "high"


def test_the_pace_is_found_when_the_read_decoy_reports_after_the_sign_in(site):
    """The decoy a password is read in and the one it opens can be on different agents, and arrive out of order. The
    sign-in comes first and says only "understood"; the visit to the read decoy, later, supplies the pace."""
    app, db = site
    now = timezone.now()
    # The use reaches the manager first: no visit to app-01/shell is on record, so only "understood".
    sign_in(db, "db", trails.user("a", "app-01", "shell", 0), trails.password("a", "app-01", "shell", 0), now, peer="10.0.0.80")
    incident = Incident.objects.get(source="10.0.0.80")
    assert incident.driver["verdict"] == "thinking"
    # The read arrives now, stamped three seconds before the use: the pace is found and the verdict rises.
    touch(app, "shell", peer="10.0.0.80", at=now - timedelta(seconds=3), v=2, stream={**told()["stream"], "bytes_in": 20})
    incident.refresh_from_db()
    assert incident.driver["verdict"] == "very-likely"
    assert {s["kind"] for s in incident.driver["signs"]} == {"understood", "pace"}


def test_many_hits_of_a_scanner_cost_no_look(site, django_assert_num_queries):
    _, db = site
    touch(db, "db", peer="10.0.0.50")
    finding = Finding(rule="decoy-service-data", incident=Incident(source_kind="peer", pk=1), incident_id=1, evidence=services.Observation(detail=told(user_agent="zgrab")))
    with django_assert_num_queries(0):
        assert driver.look([finding] * 500) == []


def test_the_record_says_who_is_behind_it_and_marks_the_one_that_showed_it(site):
    """What Wazuh reads is one line a hit: one line of an incident, and only one, says that an agent is very likely."""
    app, db = site
    now = timezone.now()
    first = sign_in(app, "shell", "root", "admin123", now - timedelta(seconds=40), lasted=2000)
    assert "behind" not in export.record(Delivery(kind="record", evidence=first))["finding"]
    used = sign_in(db, "db", trails.user("a", "app-01", "shell", 0), trails.password("a", "app-01", "shell", 0), now - timedelta(seconds=30))
    again = sign_in(db, "db", trails.user("a", "app-01", "shell", 0), trails.password("a", "app-01", "shell", 0), now - timedelta(seconds=20))
    lines = [export.record(Delivery(kind="record", evidence=Observation.objects.get(pk=obs.pk)))["finding"] for obs in (first, used, again)]
    assert [(f.get("behind"), f.get("behind_first")) for f in lines] == [("very-likely", None), ("very-likely", True), ("very-likely", None)]
