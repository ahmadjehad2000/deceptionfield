"""Usage metering: what each client used on each UTC day, and the monthly export built on it.

`SensorUsage.retained` is a live count that retention lowers, so it cannot bill a past month. A UsageDay row is
durable: the worker measures today's row once a minute (`roll`) and closes it after the day ends; a closed day is
final. Its state is explicit: USAGE_TRANSITIONS, moved only by `move_day`; the UsageDay constraints tie
`closed_at` to the state.

Measures of a day (UTC):
- `events`: the observations of the client's sites that the manager accepted in the day (`Observation.ingested`,
  the manager's clock, never the sensor's).
- `sensors`: the client's sensors, not retired, whose last report fell in the day.
- `decoys`: the listeners and decoy files in those sensors' last reports.
- `tokens`: the canary tokens enabled at some time in the day.
Every measure only rises while the day is open (`measure` keeps the highest value seen), so `sensors`, `decoys`
and `tokens` are peaks, and retention running during the day cannot lower `events`.

A day the worker never ran for is created and closed late, from the rows still retained: its events are those
retention has left, and its sensors only those that have not reported since. That is accepted. Days are filled
back to the client's last row, at most BACKFILL days; a client's first row is the day the worker first saw it.

No model imports at module level: models.py takes USAGE_STATES for its constraints.
"""
from __future__ import annotations

import csv
import io
from calendar import monthrange
from datetime import date, datetime, time, timedelta, timezone as tz

USAGE_STATES = ("open", "closed")
USAGE_EVENTS = ("measure", "close")
USAGE_TRANSITIONS = {("open", "measure"): "open", ("open", "close"): "closed"}
MEASURES = ("events", "sensors", "decoys", "tokens")
CLOSE_AFTER = timedelta(minutes=5)  # How long after midnight UTC a day stays open.
BACKFILL = 62  # Days of missed worker time `roll` fills back for a client.
MAX_MONTHS = 36  # The longest range one export covers.
COLUMNS = ("client", "client_name", "month", "events", "peak_sensors", "peak_decoys", "peak_tokens", "complete",
           "ai_calls", "ai_tokens")
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")  # What makes a spreadsheet read a cell as a formula.


def move_day(day, event: str, now: datetime, measured: dict | None = None) -> None:
    """Move `day` by `event` (USAGE_TRANSITIONS), the only writer of its state. `measure` takes the day's
    `measured` counts (and only it) and keeps the higher of each and what is stored; `close` stamps `closed_at`.
    ValueError for a move the table lacks, which is every move of a closed day, or when the row is no longer in
    the state `day` holds (nothing is written then)."""
    from django.db.models import F
    from django.db.models.functions import Greatest

    from .models import UsageDay

    state = USAGE_TRANSITIONS.get((day.state, event))
    if state is None:
        raise ValueError(f"No usage move {event!r} from {day.state!r}")
    if (event == "measure") != (measured is not None):
        raise ValueError("Only a measure carries counts, and it must")
    fields = {"state": state}
    if event == "close":
        fields["closed_at"] = now
    else:
        fields.update({name: Greatest(F(name), measured[name]) for name in MEASURES})
    if not UsageDay.objects.filter(pk=day.pk, state=day.state).update(**fields):
        raise ValueError("The usage day moved meanwhile")
    day.state = state
    if event == "close":
        day.closed_at = now
    else:
        for name in MEASURES:
            setattr(day, name, max(getattr(day, name), measured[name]))


def _span(day: date) -> tuple[datetime, datetime]:
    """The UTC instants a day runs between: [start, end)."""
    start = datetime.combine(day, time.min, tzinfo=tz.utc)
    return start, start + timedelta(days=1)


def measure(days) -> dict:
    """{(client slug, day): {events, sensors, decoys, tokens}} for these UsageDay rows, as the database stands
    now, in three queries for any number of rows."""
    from django.db.models import Count
    from django.db.models.functions import TruncDate

    from .health import _part
    from .models import CanaryToken, Observation, Sensor

    counts = {(row.client_id, row.day): dict.fromkeys(MEASURES, 0) for row in days}
    if not counts:
        return counts
    slugs = sorted({slug for slug, _ in counts})
    start, end = _span(min(day for _, day in counts))[0], _span(max(day for _, day in counts))[1]
    accepted = (Observation.objects.filter(sensor__site__client_id__in=slugs, ingested__gte=start, ingested__lt=end).exclude(provenance="detection")
                .annotate(day=TruncDate("ingested", tzinfo=tz.utc)).order_by()
                .values_list("sensor__site__client_id", "day").annotate(n=Count("pk")))
    for slug, day, n in accepted:
        if (slug, day) in counts:
            counts[slug, day]["events"] = n
    # The sensor that canary observations belong to (canaries.token_sensor) is not part of a fleet.
    seen = (Sensor.objects.filter(site__client_id__in=slugs, retired=False, seen__gte=start, seen__lt=end)
            .exclude(credential__startswith="!").values_list("site__client_id", "seen", "report"))
    for slug, at, report in seen:
        row = counts.get((slug, at.astimezone(tz.utc).date()))
        if row is not None:
            row["sensors"] += 1
            row["decoys"] += len(_part(report, "listeners")) + len(_part(report, "files"))
    tokens = (CanaryToken.objects.filter(site__client_id__in=slugs, created__lt=end)
              .values_list("site__client_id", "created", "state", "disabled_at"))
    days_of = {}
    for slug, day in counts:
        days_of.setdefault(slug, []).append(day)
    for slug, created, state, disabled_at in tokens:
        for day in days_of[slug]:
            day_start, day_end = _span(day)
            if created < day_end and (state == "active" or disabled_at >= day_start):
                counts[slug, day]["tokens"] += 1
    return counts


def roll(now: datetime) -> int:
    """Bring the usage days up to `now`: give every live client a row for today (and for the days since its last
    row, at most BACKFILL), measure every open day, and close those before today. Returns how many days it
    measured. Idempotent, and safe beside another worker: rows one holds are skipped by the other."""
    from django.db import transaction
    from django.db.models import Max

    from .models import Client, UsageDay

    today = now.astimezone(tz.utc).date()
    with transaction.atomic():
        latest = dict(UsageDay.objects.order_by().values_list("client_id").annotate(Max("day")))
        missing = []
        for slug in Client.objects.filter(archived=False).order_by("slug").values_list("slug", flat=True):
            first = max(latest[slug] + timedelta(days=1), today - timedelta(days=BACKFILL)) if slug in latest else today
            missing.extend(UsageDay(client_id=slug, day=first + timedelta(days=n))
                           for n in range((today - first).days + 1))
        UsageDay.objects.bulk_create(missing, ignore_conflicts=True)
        days = list(UsageDay.objects.select_for_update(skip_locked=True).filter(state="open", day__lte=today)
                    .order_by("client_id", "day"))
        measured = measure(days)
        for day in days:
            move_day(day, "measure", now, measured[day.client_id, day.day])
            # Closed only after a grace period: an observation stamped just before midnight commits just after.
            if day.day < today and now >= _span(day.day)[1] + CLOSE_AFTER:
                move_day(day, "close", now)
    return len(days)


def parse_month(value: str) -> date:
    """`YYYY-MM` as the first day of that month; ValueError for anything else."""
    try:
        if len(value) != 7 or value[4] != "-" or not (value[:4] + value[5:]).isascii() \
                or not (value[:4] + value[5:]).isdigit() or value[:4] == "9999":
            raise ValueError
        return date(int(value[:4]), int(value[5:]), 1)
    except (ValueError, TypeError):
        raise ValueError("A month is written YYYY-MM") from None


def month_text(month: date) -> str:
    return f"{month.year:04d}-{month.month:02d}"


def next_month(month: date) -> date:
    return date(month.year + month.month // 12, month.month % 12 + 1, 1)


def month_range(first: str, last: str) -> tuple[date, date]:
    """The months `first` to `last` (each `YYYY-MM`, both included) as their first days; ValueError when one is
    not a month, they are out of order, or the range is longer than MAX_MONTHS."""
    start, end = parse_month(first), parse_month(last)
    if end < start:
        raise ValueError("The range ends before it starts")
    if (end.year - start.year) * 12 + end.month - start.month >= MAX_MONTHS:
        raise ValueError(f"A range covers at most {MAX_MONTHS} months")
    return start, end


def monthly(clients, first: date, last: date) -> list[dict]:
    """One row per client and month that has usage days, for the months `first` to `last` (first days, both
    included), ordered by month then client: {client, client_name, month, events, peak_sensors, peak_decoys,
    peak_tokens, complete, ai_calls, ai_tokens}. `events` is the sum of the days; each peak the highest day;
    `complete` is true when every day of the month is closed, so the row can no longer change. `ai_calls` counts
    the month's calls to an AI provider for the client (AiCall rows, without those refused for the budget) and
    `ai_tokens` their tokens, in and out. Two queries."""
    from django.db.models import Count, F, Max, Q, Sum
    from django.db.models.functions import TruncMonth

    from .models import AiCall, UsageDay

    names = {client.slug: client.name for client in clients}
    months = (UsageDay.objects.filter(client_id__in=list(names), day__gte=first, day__lt=next_month(last))
              .annotate(month=TruncMonth("day")).order_by().values("client_id", "month")
              .annotate(total=Sum("events"), peak_sensors=Max("sensors"), peak_decoys=Max("decoys"),
                        peak_tokens=Max("tokens"), closed=Count("pk", filter=Q(state="closed"))))
    calls = {(row["client_id"], month_text(row["month"])): (row["calls"], row["tokens"]) for row in (
        AiCall.objects.filter(client_id__in=list(names), at__gte=_span(first)[0], at__lt=_span(next_month(last))[0])
        .exclude(outcome="budget").annotate(month=TruncMonth("at", tzinfo=tz.utc)).order_by()
        .values("client_id", "month").annotate(calls=Count("pk"), tokens=Sum(F("tokens_in") + F("tokens_out"))))}
    rows = [{"client": row["client_id"], "client_name": names[row["client_id"]], "month": month_text(row["month"]),
             "events": row["total"], "peak_sensors": row["peak_sensors"], "peak_decoys": row["peak_decoys"],
             "peak_tokens": row["peak_tokens"],
             "complete": row["closed"] == monthrange(row["month"].year, row["month"].month)[1]} for row in months]
    for row in rows:
        row["ai_calls"], row["ai_tokens"] = calls.get((row["client"], row["month"]), (0, 0))
    return sorted(rows, key=lambda row: (row["month"], row["client"]))


def _cell(value) -> str:
    """A CSV cell. Text that a spreadsheet would read as a formula is prefixed with `'`."""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    return "'" + text if isinstance(value, str) and text.startswith(FORMULA_STARTS) else text


def to_csv(rows) -> str:
    """`monthly` rows as CSV text: a header line of COLUMNS, then one line per row."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for row in rows:
        writer.writerow([_cell(row[column]) for column in COLUMNS])
    return out.getvalue()
