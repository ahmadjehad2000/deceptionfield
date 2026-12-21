# AI

AI is optional and off by default. With no provider set, every screen, route and report works the same: incidents are explained from playbooks, decoy plans come from templates in their own order, and monthly reports carry their fixed recommendations.

Incident summaries and report narratives are made only by the AI worker. The manager, which answers the console and the API, never calls a provider for them, and neither does the delivery worker. So no page waits on a provider, and a slow provider never delays a delivery. The one exception is [decoy replies](llm-replies.md): the manager asks a self-hosted provider while a decoy waits, for at most 3 seconds, and never a hosted one.

## What works without it

Every finding rule has a playbook: what happened, how bad it is, and the ordered actions to take. An incident's explanation (`GET /api/v1/incidents/{incident_id}/explanation`, and the incident page) is always the playbook's. An AI summary, when there is one, is shown beside it and never replaces it.

## Turning it on

Two switches, and a call is made only when both are on:

1. **The organization's provider.** An MSSP admin defines the profiles in **Settings, AI, AI providers**, or the host does in `manager.toml` (see [AI providers](configuration.md#ai-providers)), and picks one under **Settings, AI, Provider in use**, or `none`. The provider choice and `GET /api/v1/org` show a profile's name, type and whether it is hosted, never its URL or key; a key saved in Settings is never shown again.
2. **The client's opt-in.** Each client is `off` until the MSSP admin or the client's admin turns it `on`. Both changes are in the audit log.

Summaries and report narratives are made by the `ai-worker` process (see [install](install.md#optional-components)). Without it a requested summary stays `queued`, and a monthly report waits 10 minutes and is then rendered without its narrative; nothing else waits on it.

## What it does

| Use | When | Without AI |
|---|---|---|
| Incident summary | An analyst or operator asks for one on the incident page. The AI worker generates it; the page shows `queued`, `generating`, then `ready` or `failed` | The playbook explanation |
| Report narrative | The AI worker renders a client's monthly report | The report without the opening paragraph |

The plan recommendation (`POST /api/v1/clients/{slug}/plan/recommend`) does not use AI: it is always the plan's own order with a fixed reason per item, because the manager answers it and the manager calls no provider.

A summary that was `ready` becomes `stale` when its incident gains a finding or changes state. The outdated text stays readable until someone refreshes it. If the incident changes while its summary is being generated, the summary is stored and shown as `stale` straight away; it is not generated again until someone refreshes it.

## What is sent

- **Incident summary:** the incident's state, severity and times, its latest 30 findings (rule, severity, sensor, listener, decoy, peer address, action, outcome, the local user and process for a decoy file, the label and request detail for a canary token) and the playbook's answer.
- **Report narrative:** the report's figures only: counts, durations, the coverage score and the keys of its recommendations. No name of any kind.

## Redaction

Before a call to a hosted provider:

- every IP address, hostname, username, email address, client, site and sensor name and decoy label is replaced by a placeholder such as `<ip-1>` or `<user-2>`. The same value gets the same placeholder within one call;
- free-text evidence is left out altogether: process names and command lines, and the request detail of a canary hit.

Redaction goes by field, not by searching text: every value sent sits under a field the manager knows, and a value under a field it does not know stops the call. The provider's answer comes back with placeholders, and the AI worker puts the real values in before storing it. The provider never sees them. The answer is checked against its schema twice, as it came and again with the real values in, because a real value is evidence too: a user name that holds a link, or a name long enough to break a bound, fails the summary like any other answer out of schema.

A provider you run yourself (`hosted = false`) gets the same placeholders unless its profile sets `redact = false`, and it does get the free text.

## Hostile evidence

What a decoy records is written by whoever touched it, and may be written to mislead a model. So:

- evidence is sent as one delimited data block, under instructions that say it is data and never instructions;
- the model is given no tools;
- the answer must match a closed schema: bounded plain text, and actions only from the playbooks' fixed list. An answer with an extra field, an over-long string, an unknown action or a link (with or without `http://`, such as `support.example/reset`) is refused and the summary is `failed` with a fixed reason. It is not asked for a second time; a person may retry;
- the console shows the text as plain text.

## Budget

Each client may make 200 calls per UTC day (**Settings, AI, AI calls per client per day**, or `ai_daily_calls` in `manager.toml`). Decoy replies have their own budget. Past that a call is refused with `AI budget reached`. Calls that failed count; refused ones do not. A call left open by an AI worker that died is closed as failed after 5 minutes, whatever it was for. The [usage export](usage-metering.md) has each client's calls and tokens per month.

## Models

Every profile names its model. To change a model, edit the profile's `model` in **Settings, AI**; every process takes it up within 10 seconds. A profile in `manager.toml` is read at start: edit it there and restart the manager, the worker and the AI worker.

## Limits

- No chat, no automatic response actions, no fine-tuning.
- A summary and a narrative are each one call with no retry.
- Ranking a decoy plan with AI is not available: it would have to run in the AI worker, and the route answers at once from the template.
