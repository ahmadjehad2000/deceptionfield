"""Usage metering: durable daily rows through an explicit state, and the monthly export that sums them."""
import csv
import io
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from django.db import IntegrityError, transaction
from django.test import Client as HttpClient

from deceptionfield import canaries, tenancy, usage
from deceptionfield.models import CanaryToken, Client, Observation, Revision, Sensor, UsageDay

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
API = "/api/v1"


def at(day, hour=12, month=12):
    return datetime(2026, month, day, hour, tzinfo=timezone.utc)


def sensor(site, name, seen=None, **report):
    row = Sensor.objects.create(site_id=site, name=name, credential=name.ljust(64, "x"), seen=seen, report=report)
    Revision.objects.create(sensor=row, digest="d" * 64, manifest={"placements": []}, actor="t")
    return row


def observe(row, ingested, n=1):
    revision = row.revision_set.get()
    # `observed` is the sensor's clock and deliberately a month away: only `ingested` may decide the day.
    return [Observation.objects.create(event_id=uuid.uuid4(), sensor=row, revision=revision, ingested=ingested,
                                       observed=ingested - timedelta(days=31), listener="ssh", peer="10.0.0.1",
                                       action="deny", outcome="blocked") for _ in range(n)]


@pytest.fixture
def two(django_user_model):
    """Clients `a` and `b`, a site and a sensor each, and one user per role."""
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    users = {"boss": boss}
    for slug in ("a", "b"):
        tenancy.create_client(SYSTEM, slug, f"Client {slug.upper()}")
        tenancy.create_site(SYSTEM, slug, f"{slug}1")
        sensor(f"{slug}1", f"s{slug}")
    Client.objects.filter(pk="default").update(archived=True)  # Leave only the two clients under test live.
    for name, grant in (("analyst", {"org_role": "mssp_analyst"}),
                        ("admin_a", {"client": "a", "client_role": "client_admin"}),
                        ("viewer_a", {"client": "a", "client_role": "client_viewer"})):
        users[name] = django_user_model.objects.create_user(name)
        tenancy.grant(SYSTEM, users[name], **grant)
    return users


def get(user, path):
    http = HttpClient()
    http.force_login(user)
    return http.get(API + path)


def test_csv_sums_match_the_database(two):
    """The exit check: three days across a month boundary, two clients, and the CSV agrees with direct counts."""
    sa, sb = Sensor.objects.get(pk="sa"), Sensor.objects.get(pk="sb")
    for day, month, n_a, n_b in ((29, 11, 3, 1), (30, 11, 5, 0), (1, 12, 2, 7)):
        observe(sa, at(day, 9, month), n_a)
        observe(sb, at(day, 23, month), n_b)  # Late in the day: still that UTC day.
        usage.roll(at(day, 23, month) + timedelta(minutes=59))
    usage.roll(at(2))
    response = get(two["boss"], "/usage.csv?from=2026-11&to=2026-12")
    assert response.status_code == 200 and response["Content-Type"].startswith("text/csv")
    assert "attachment" in response["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(response.content.decode())))
    assert list(rows[0]) == list(usage.COLUMNS)
    got = {(row["client"], row["month"]): int(row["events"]) for row in rows}

    def stored(slug, year, month):
        return Observation.objects.filter(sensor__site__client_id=slug, ingested__year=year,
                                          ingested__month=month).count()

    assert got == {(slug, f"2026-{month}"): stored(slug, 2026, month) for slug in ("a", "b") for month in (11, 12)}
    assert sum(got.values()) == Observation.objects.count() == 18
    # November lacks its first 28 days and December is not over: neither month is final yet.
    assert {row["complete"] for row in rows} == {"false"}
    assert get(two["boss"], "/usage?from=2026-11&to=2026-12").json() == [
        {**row, **{key: int(row[key]) for key in ("events", "peak_sensors", "peak_decoys", "peak_tokens",
                                                    "ai_calls", "ai_tokens")},
         "complete": False} for row in rows]


def test_closed_day_is_never_rewritten(two):
    sa = Sensor.objects.get(pk="sa")
    observe(sa, at(1), 2)
    usage.roll(at(1))
    usage.roll(at(2))
    day = UsageDay.objects.get(client_id="a", day=date(2026, 12, 1))
    assert (day.state, day.events) == ("closed", 2) and day.closed_at == at(2)
    observe(sa, at(1, 13), 5)  # Arrives in the table after the close (a late backfill, say).
    usage.roll(at(2, 13))
    for event in usage.USAGE_EVENTS:
        with pytest.raises(ValueError):
            usage.move_day(day, event, at(3), dict.fromkeys(usage.MEASURES, 99) if event == "measure" else None)
    day.refresh_from_db()
    assert (day.state, day.events, day.closed_at) == ("closed", 2, at(2))


def test_roll_is_idempotent_and_closes_past_days(two):
    def snapshot():
        return list(UsageDay.objects.order_by("client_id", "day").values_list(
            "client_id", "day", "state", "events", "closed_at"))

    observe(Sensor.objects.get(pk="sa"), at(1), 4)
    usage.roll(at(1))
    first = snapshot()
    usage.roll(at(1))
    assert snapshot() == first == [("a", date(2026, 12, 1), "open", 4, None), ("b", date(2026, 12, 1), "open", 0, None)]
    Client.objects.filter(pk="b").update(archived=True)
    usage.roll(at(4))  # The worker was down for two days: they are filled in and closed late.
    usage.roll(at(4))
    assert snapshot() == [
        ("a", date(2026, 12, 1), "closed", 4, at(4)), ("a", date(2026, 12, 2), "closed", 0, at(4)),
        ("a", date(2026, 12, 3), "closed", 0, at(4)), ("a", date(2026, 12, 4), "open", 0, None),
        ("b", date(2026, 12, 1), "closed", 0, at(4))]  # Archived: its open day closes and no new one starts.


def test_usage_transition_table_is_exhaustive(two):
    table = {("open", "measure"): "open", ("open", "close"): "closed"}
    assert usage.USAGE_STATES == ("open", "closed") and usage.USAGE_EVENTS == ("measure", "close")
    for state in usage.USAGE_STATES:
        for event in usage.USAGE_EVENTS:
            assert usage.USAGE_TRANSITIONS.get((state, event)) == table.get((state, event)), (state, event)
    assert set(usage.USAGE_TRANSITIONS) == set(table)
    day = UsageDay.objects.create(client_id="a", day=date(2026, 12, 1))
    for fields in ({"state": "closed"}, {"closed_at": at(2)}, {"state": "final"}):  # The stamp is tied to the state.
        with pytest.raises(IntegrityError), transaction.atomic():
            UsageDay.objects.filter(pk=day.pk).update(**fields)
    with pytest.raises(IntegrityError), transaction.atomic():
        UsageDay.objects.create(client_id="a", day=date(2026, 12, 1))


def test_scope_by_role(two):
    for slug in ("sa", "sb"):
        observe(Sensor.objects.get(pk=slug), at(1))
    usage.roll(at(1))
    query = "?from=2026-12&to=2026-12"

    def clients(name, extra=""):
        response = get(two[name], f"/usage{query}{extra}")
        assert response.status_code == 200, response.content
        return [row["client"] for row in response.json()]

    assert clients("boss") == clients("analyst") == ["a", "b"]
    for bad in ("?from=%0A202-01&to=%0A202-01", "?from=2026-12&to=9999-12"):  # Crafted months are refused, not a 500.
        assert [get(two["boss"], f"/usage{suffix}{bad}").status_code for suffix in ("", ".csv")] == [422, 422]
    assert clients("boss", "&client=b") == ["b"]
    assert clients("admin_a") == clients("admin_a", "&client=a") == ["a"]
    for path in ("/usage", "/usage.csv"):
        assert get(two["admin_a"], f"{path}{query}&client=b").status_code == 404  # Invisible, so not found.
        assert get(two["viewer_a"], f"{path}{query}").status_code == 403
        assert get(two["viewer_a"], f"{path}{query}&client=a").status_code == 403
        assert get(two["viewer_a"], f"{path}{query}&client=b").status_code == 404
        assert b"Client B" not in get(two["admin_a"], f"{path}{query}").content
        assert get(two["boss"], f"{path}?from=2026-12&to=2026-11").status_code == 422
        assert get(two["boss"], f"{path}?from=December&to=2026-12").status_code == 422


def test_csv_cells_cannot_start_a_formula():
    row = {"client": "-acme", "client_name": "=HYPERLINK(\"http://x\")", "month": "2026-12", "events": 5,
           "peak_sensors": 1, "peak_decoys": 2, "peak_tokens": 3, "complete": True, "ai_calls": 4, "ai_tokens": 90}
    names = ("+1", "@SUM(A1)", "\tx", "\rx", "Plain, with a comma")
    text = usage.to_csv([row] + [{**row, "client": "ok", "client_name": name} for name in names])
    parsed = list(csv.reader(io.StringIO(text, newline="")))
    assert parsed[1] == ["'-acme", "'=HYPERLINK(\"http://x\")", "2026-12", "5", "1", "2", "3", "true", "4", "90"]
    assert [line[1] for line in parsed[2:]] == ["'+1", "'@SUM(A1)", "'\tx", "'\rx", "Plain, with a comma"]
    assert not any(cell.startswith(usage.FORMULA_STARTS) for line in parsed for cell in line)


def test_peaks_keep_the_maximum(two):
    up = {"ready": True, "actual": 1, "port": 80}
    web = sensor("a1", "web", seen=at(1, 10), listeners={"http": up, "ssh": up}, files={"notes": {"state": "present"}})
    sensor("a1", "old", seen=at(1, 10) - timedelta(days=3), listeners={"http": up})  # Not seen today.
    token = canaries.create(SYSTEM, "a", "a1", "url", "planted")
    CanaryToken.objects.filter(pk=token.pk).update(created=at(1, 9))
    seen = observe(web, at(1, 10), 3)

    def day():
        usage.roll(at(1, 11))
        return UsageDay.objects.filter(client_id="a").values_list("events", "sensors", "decoys", "tokens").get()

    assert day() == (3, 1, 3, 1)
    # Everything measured goes away within the day: retention, a retired sensor, a disabled token.
    Observation.objects.filter(pk__in=[obs.pk for obs in seen]).delete()
    Sensor.objects.filter(pk="web").update(retired=True)
    canaries.move(SYSTEM, token.pk, "disable")
    assert day() == (3, 1, 3, 1)
    assert usage.monthly([Client.objects.get(pk="a")], date(2026, 12, 1), date(2026, 12, 1)) == [
        {"client": "a", "client_name": "Client A", "month": "2026-12", "events": 3, "peak_sensors": 1,
         "peak_decoys": 3, "peak_tokens": 1, "complete": False, "ai_calls": 0, "ai_tokens": 0}]
