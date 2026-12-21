# Monthly client reports

The manager makes one PDF report per client and month, under the organization's own name, colour and logo. The workers render last month's report for every client at the start of each month, and any finished month on request.

## What a report contains

Everything in a report is collected once into one set of figures; the PDF draws only those figures, and `GET /api/v1/reports/{id}` returns the same ones as `data`. Months are UTC.

| Section | Content | Where it comes from |
|---|---|---|
| Header | Organization name, client name, month, time generated | The organization's display name (its name when none is set) |
| Incidents | Total, by severity, by resolution, still open; a table of up to ten, highest severity first, then oldest: `INC-<id>`, the title of its first finding, severity, state | Incidents the manager created in the month. An incident created earlier that was still being worked in the month is not counted. "Still open" means not resolved when the report was rendered |
| Activity | Hits on the client's decoys in the month, a chart of hits per day, and a table of the ten busiest sources with their country, network and whether a blocklist lists them | The month's observations and the sources' [enrichment](enrichment.md). Reports made before 0.2.4 have no such section |
| Time to acknowledge | Median, 90th percentile, and how many incidents were measured | The time from an incident's creation to its acknowledgement, over the month's incidents that have been acknowledged. The 90th percentile is the nearest rank: the value at position ceil(0.9 × n) of the sorted times. With none acknowledged it reads "not enough data" |
| Coverage as of the render date | The coverage score and each surface's state | [Monitoring](monitoring.md) at the moment of rendering, not at the end of the month |
| Fleet as of the render date | Sensors and decoys counted by state | The same, at the moment of rendering |
| Usage | Events, peak sensors, peak decoys, peak canary tokens | The month's row of the [usage export](usage-metering.md). Marked provisional when the month is not `complete`; "No usage was measured" when the month has no row |
| Recommendations | Sentences from a fixed table | See below |

### Recommendations

The recommendations are a fixed table. A sentence is listed when its condition holds; no text is written freely and no AI is involved.

| Key | Listed when |
|---|---|
| `unprotected-surface` | A surface is `unprotected` |
| `silent-sensors` | At least one sensor is `silent` |
| `decoys-need-attention` | At least one decoy is `drifted`, `absent` or `failed` |
| `unacknowledged-incidents` | Any incident of the client, from any month, is in state `open` and was created more than 24 hours before the render |
| `slow-acknowledge` | The median time to acknowledge is over 4 hours |
| `no-notice-destination` | No organization or client [destination](notifications.md) appears in the client's delivery health, so nobody receives its incident notices |
| `quiet-month` | No incident was created in the month. The sentence suggests a trip test |

With none listed the section reads "Nothing to recommend this month."

## States

A report is in one of four states.

| State | Meaning |
|---|---|
| `queued` | Waiting for a worker |
| `rendering` | A worker has claimed it |
| `ready` | The PDF exists and can be downloaded |
| `failed` | It could not be made. The reason is `Render failed` or `Month not finished`; the cause of a failed render is in the worker's log, never in the report |

| From | Move | To |
|---|---|---|
| `queued` | the worker starts it | `rendering` |
| `rendering` | the render succeeds | `ready` |
| `rendering` | the render fails | `failed` |
| `rendering` | no result after 5 minutes (the worker died) | `queued` |
| `failed` | someone retries | `queued` |
| `ready` | someone regenerates | `queued` |

No other move exists. Only `ready` holds a PDF, its SHA-256 and a rendered time.

## Scheduling

Every minute the worker:

1. Queues last month's report for every client that is not archived and existed before that month ended, if the client has none for it yet. This starts on the 1st and repeats, so a client that was missed is picked up at the next minute.
2. Puts back in the queue any report left `rendering` for more than 5 minutes.
3. Renders up to three queued reports, oldest first.

So at most three reports are rendered per minute, and an installation with many clients takes some minutes on the 1st. `worker --once` makes one pass of this too, after its deliveries.

### Reports with an AI narrative

The worker never calls an AI provider, so that a slow provider cannot delay a delivery. A report may open with a paragraph written by AI (see [AI](ai.md)) only when the organization has a provider and the client has opted in, and only the AI worker (`ai-worker`) asks for it:

- The worker renders the reports of every other client, without the paragraph.
- The AI worker renders the queued reports of the clients who can have the paragraph, up to three per pass, and puts back any it left `rendering` for more than 5 minutes.
- A report that has been `queued` for more than 10 minutes is rendered by the worker without the paragraph. So with no AI worker running, those clients' reports arrive 10 minutes later and are otherwise the same.

A report is claimed by one worker at a time and is never rendered twice.

## Email

A client admin or an MSSP admin lists up to ten addresses under **Reports, Email** on the client page (`PUT /api/v1/clients/{slug}/reports/email` with `{recipients}`, audited as `client.report_recipients.set`). Once **Settings, Reports, Email reports through** names an enabled organization email destination, each scheduled report is emailed to the client's addresses, through that destination's server, within a minute of being rendered: a short note with the PDF's SHA-256, and the PDF attached as `CLIENT-YYYY-MM.pdf`. Each report is sent once; the list shows when, and why a send failed (for example `SMTP recipients refused`). A failed send is not retried: the report stays downloadable. Reports someone requested or regenerated are not emailed, and a scheduled report not sent within 7 days of rendering is not sent at all.

## Request, retry, regenerate

An MSSP admin or the client's admin can ask for the report of any finished month, in the [console](console.md#reports) or with `POST /api/v1/clients/{slug}/reports` ([API](api.md#reports)).

- **No report yet**: one is queued.
- **`failed`**: it is queued again (retry).
- **`ready`**: nothing happens unless you regenerate. Regenerating drops the old PDF at once; there is nothing to download until the new one is ready.
- **`queued` or `rendering`**: returned as it is.

Refused (422): a month that has not ended, and a month that ended before the client was added.

Requests and regenerations are written to the audit log as `report.request` and `report.regenerate`. Reports the worker queues by schedule are not audited; they show "Scheduled" in place of a requester.

## White label

The header band carries the organization's branding (see [Console](console.md#branding)):

- **Display name**: the header text and the PDF's author. Without one, the organization's name is used and the footer names deceptionfield. With one, the product's name does not appear anywhere.
- **Primary colour**: the header band and the section headings. Only `#rrggbb` is used; otherwise a dark grey.
- **Logo**: a PNG, drawn left of the name. A logo that cannot be decoded is left out and the report is made without it.

## Fonts

By default the report uses the built-in Helvetica, which draws Latin-1 text (Western European languages). For other scripts, upload a TrueType font in **Settings, Reports** (or set [`report_font`](configuration.md#manager) in `manager.toml`); the next report uses it, with no restart. Any character the active font cannot draw is replaced with `?`; a name in another script never stops a report.

## The portal

A client viewer sees the list of their client's reports on the monitoring page and can download the ready ones. They cannot request, retry or regenerate: the API answers 403. Another client's report is 404.

## CLI

On the manager host:

```bash
deceptionfield report --client acme --month 2026-11 [--out report.pdf]
```

This renders a finished month at once and writes the PDF (by default `<client>-<YYYY-MM>.pdf` in the current directory), without an AI narrative. It stores nothing: no report appears in the console and no existing report changes.

## Limits

- **Short retention.** A report counts the incidents still stored when it is rendered. If retention is shorter than a month, incidents from the start of the month may already be gone, and the report does not say so. Regenerating an old month later has the same effect.
- **Incidents created by an upgrade.** An upgrade of a database that predates incidents creates them all at once, so they all count in the month of the upgrade.
- **Coverage and fleet are not historical.** They describe the moment of rendering, and a regenerated report shows today's.
- **Only scheduled reports are emailed.** A report someone requested or regenerated is downloaded, not emailed, and a failed send is not retried; see [Email](#email).
- **One report per client.** There are no per-site reports and no custom templates.
