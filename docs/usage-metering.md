# Usage metering

The manager records what each client used on each day and exports it per month, as JSON or CSV. The export is meant for billing: it holds counts only, no prices and no invoices.

## What is measured

One row per client and UTC day, with four counts:

| Count | What it is |
|---|---|
| `events` | Observations of the client's sites that the manager accepted during the day. The time used is when the manager stored the observation, never the sensor's clock |
| `sensors` | The client's sensors, not retired, whose last report fell in the day |
| `decoys` | The listeners and decoy files in those sensors' last reports |
| `tokens` | Canary tokens that were enabled at some time in the day |

The worker measures once a minute. A count is only ever raised while its day is open: each measurement keeps the higher of the new value and the stored one. So `sensors`, `decoys` and `tokens` are peaks for the day, and retention removing observations during the day does not lower `events`.

## Open and closed days

A day is `open` or `closed`.

- **Open**: the worker still measures it. Its counts can rise.
- **Closed**: final. A day closes five minutes after midnight UTC, at the worker's next minute, and is never changed afterwards. The five minutes let observations accepted just before midnight finish being stored.

Retention does not touch these rows: a closed day keeps its counts after the observations it counted are deleted.

## Monthly export

The export has one row per client and month, for the months in which the worker measured the client.

| Column | Meaning |
|---|---|
| `client` | The client's slug |
| `client_name` | The client's name |
| `month` | `YYYY-MM` |
| `events` | The sum of the month's days |
| `peak_sensors` | The highest day of the month |
| `peak_decoys` | The highest day of the month |
| `peak_tokens` | The highest day of the month |
| `complete` | `true` when every day of the month has a closed row. The row can then no longer change. Until then the figures can still rise |
| `ai_calls` | Calls made to an AI provider for the client in the month (UTC): incident summaries and report narratives, failed calls included, calls refused for the [daily budget](ai.md#budget) not. `0` without AI. [Decoy replies](llm-replies.md) have their own budget and are not counted here |
| `ai_tokens` | The tokens of those calls, sent and received, as the provider reported them |

Rows are ordered by month, then client. A range covers at most 36 months.

**Who can read it.** An MSSP admin or analyst gets every client. A client admin gets their own clients. A client viewer (the portal) gets 403. Naming a client you cannot see is 404.

**API.** `GET /api/v1/usage?from=YYYY-MM&to=YYYY-MM` returns JSON and `GET /api/v1/usage.csv` the same rows as a CSV attachment; both take an optional `client`. See [API](api.md#usage).

**Console.** The [Usage page](console.md#usage) shows the same rows and links to the CSV.

**CLI.** On the manager host:

```bash
deceptionfield usage export --from 2026-11 --to 2026-12 [--client acme] [--out usage.csv]
```

It writes every client's rows, archived clients included, to the file or to standard output.

**Spreadsheet safety.** In the CSV, a text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with `'`, so a spreadsheet does not run it as a formula. Strip the prefix if you load the file into another program.

## Limits

- **Nothing from before metering.** Metering starts the first minute the worker runs with a version that has it. Earlier days have no rows and are not rebuilt.
- **A client's first month stays incomplete.** A client's first row is the day the worker first saw it, so the days before it in that month have no row and `complete` stays `false` for that month. The counts for the measured days are still final once those days close.
- **Days the worker missed.** When the worker was down, the missing days are created and closed late, from what is still stored: `events` counts only the observations retention has left, and `sensors` and `decoys` only the sensors that have not reported since. At most 62 days are filled back; older gaps stay gaps and their months stay incomplete.
- **`worker --once` meters once.** It runs the per-minute work a single time after its deliveries, so a cron job of it keeps metering current.
- An archived client gets no new days. Its existing rows stay; the CLI exports them, the API and the console list only clients that are not archived.
