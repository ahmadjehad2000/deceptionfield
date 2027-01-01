# Monitoring

Monitoring answers two questions: which client needs attention first, and what is wrong there. It also gives a client's own people a read-only view of their protection, the [portal](#the-portal).

Nothing here is stored except the [health history](#health-history). Every value is worked out when you ask, from the sensors' last reports, the canary tokens, the incidents and the delivery queue, and each is one of a fixed set of states. The console pages are described in [Console](console.md#dashboard), the routes in [API](api.md#monitoring).

## Sensor states

A sensor is a Docker sensor or an enrolled agent.

| State | Decided by |
|---|---|
| `retired` | The sensor was retired or revoked. Checked first, so a retired sensor is never healthy |
| `never` | It has not reported yet |
| `healthy` | Its last report is less than 90 seconds old |
| `stale` | Its last report is less than 15 minutes old, or than [the time set for this agent](agent.md#silence); or somebody stopped it on its host |
| `silent` | Its last report is older than that |

`stale` and `silent` count as needing attention.

## Decoy states

A decoy is a listener (a network decoy) or a decoy file an agent placed. The list comes from the sensor's last report.

| State | Decided by |
|---|---|
| `ok` | A listener that reports ready, or a file that is present |
| `starting` | A listener that is not ready and gives no reason |
| `failed` | A listener that is not ready and gives a reason, or a file the agent could not place. The reason is shown (up to 120 characters) |
| `drifted` | A file that was changed on the host |
| `restoring` | A file the agent is putting back |
| `absent` | A file that is missing |
| `unknown` | The sensor is not `healthy`, or the report has an entry the manager does not understand |

- Every decoy of a sensor that is not `healthy` is `unknown`. An old report is not evidence of what is on the host now.
- A retired sensor has no decoys.
- `drifted`, `absent` and `failed` count as needing attention. `unknown` does not: the sensor's own state already does.

## Surface states

The coverage map has one row per surface: `network`, `endpoint` and `tokens`; then `identity` and `cloud` when the client's profile names them (Active Directory, Microsoft 365 or Google Workspace; AWS, Azure or GCP) or it has an active tripwire of that family; then `ai` when the profile names AI tools or it has an [AI-agent tripwire](ai-agent-tripwires.md).

| State | Decided by |
|---|---|
| `protected` | `network`: at least one healthy network sensor has a listener that is `ok`. `endpoint`: at least one healthy sensor has a decoy file that is `ok`. `tokens`: the client has at least one active URL or DNS token. `identity`, `cloud`: at least one active honey credential or account of the family that something reads (a [cloud connector](cloud-tripwires.md#connector-settings-and-states) of its type in state `ok`; an Active Directory account's events are posted, so it needs none). `ai`: at least one active AI-agent tripwire |
| `degraded` | `network` or `endpoint`: the client has sensors for the surface, but none is healthy with a working decoy. `identity`, `cloud`: there are active tripwires but no working connector reads any of them |
| `unprotected` | `network` or `endpoint`: no sensor for the surface. `tokens`: no active URL or DNS token. `identity`, `cloud`, `ai`: no active tripwire |
| `planned` | A surface the profile names that nothing can cover yet. No surface is in this state in this release |

- A network sensor is a Docker sensor or an agent that serves a port. An agent that serves none is an endpoint, whatever it reports as its mode. One that has nothing to serve at all (it [started with nothing](agent.md#install-from-the-console)) counts for neither.
- A sensor counts for `endpoint` when it is an endpoint or its report lists decoy files.
- Retired sensors are left out.
- The detail column says how many sensors have a working decoy, for example `1 of 3 sensors healthy with a working decoy`.
- The console calls these states **Decoys up** (`protected`), **Decoys down** (`degraded`) and **No decoys** (`unprotected`). A state says that a decoy works, not that anybody can reach it: that is what [Check reach](#check-reach) and *Last touched* are for.

## Last touched

Every surface, decoy listener and decoy file says when someone last touched it. The manager keeps this apart from the hits themselves, so neither an agent's restart nor the clean-up of old hits turns it into *Never*. Touches from an expected source, under an exception, or by a reach check don't count. After an upgrade from 0.2.4 it is filled from the hits still stored.

## Check reach

A decoy behind a firewall rule that nobody opened is silent, and so is a quiet network. **Check reach** on a client's Monitoring page tells them apart: the client's agents open a TCP connection to each other's decoys, send nothing and close it. A minute or two later the page says, for example, *media-1 reaches 3 of 31 decoys*, and which it does not and why:

| Result | Usually |
|---|---|
| Nothing answered | A firewall between them drops the connection, or the machine's own outbound rules |
| Nothing listens | The decoy's port is closed: another address, or a firewall that refuses |
| No route | The two networks are not connected |
| Forbidden here | The firewall of the machine that tried |
| Did not report in time | The agent went away within five minutes |

- **Who can start it**: a client admin or MSSP admin; at most once in ten minutes for a client. **Settings, Check reach every (days)** (`reach.every_days`) does it by schedule, off by default. When an agent no longer reaches what it reached at the check before, that is a health event (`reach`, `lost`) and a [health notice](#health-notices).
- **No alert, and not counted**: an empty connection from an agent that was asked, to a decoy it was asked for, while the check runs, is kept as an observation with the exception `reach check N`. Whoever sends even one byte meanwhile, from the same machine, raises what they always would.
- **Your own firewall or IDS will see it**: up to 256 connections from each machine, 8 at a time.
- **What is not checked**: machines without an agent, agents older than 0.2.5, UDP decoys (SNMP, SIP), decoy hosts, and a decoy that has only a public address. A decoy on several addresses is tried on one.
- **What an agent will never do**, whoever asks: connect to a public, loopback, link-local or cloud metadata address, or to itself; try more than 256 connections, or a second check within nine minutes. `"reach": false` in the host's `agent.json` turns it off for good.

## Coverage score

The coverage score is the percent of the surfaces in the coverage map that are `protected`, rounded down: with only `network`, `endpoint` and `tokens`, 0, 33, 66 or 100. `planned` surfaces are not counted. File tokens and web app traps do not count toward `tokens`.

- A client with no saved profile has no score (`null`, shown as No plan yet).
- A new client with a profile and nothing deployed reads 0.
- The client list (`coverage` in `GET /api/v1/clients`) gives the same number.

## Delivery states

There is one row per enabled destination that carries the client's data: site and installation destinations (observation records) and the organization and client destinations that the client's [routing](notifications.md#routing) lets its incident notices reach.

| State | Decided by |
|---|---|
| `failing` | A delivery was rejected in the last 24 hours, or the destination's last completed test failed |
| `backlog` | The oldest waiting delivery is more than 5 minutes old |
| `idle` | Nothing was ever sent to it for this client |
| `ok` | None of the above |

- The states are checked in that order, so a destination that is both failing and behind shows `failing`.
- Each row also gives the number waiting (`pending`, which includes the delayed ones), the number `delayed`, the number rejected in 24 hours, the time of the oldest waiting delivery and the result sentence of the last test.
- A row never contains the destination's address, configuration or secret.
- `failing` and `backlog` count as needing attention.

## Overview ranking

`GET /api/v1/monitoring/overview` and the console dashboard list the clients you can see, the one that most needs attention first:

1. Worst severity among its unresolved incidents (critical first; a client with none comes last).
2. Number of unresolved incidents, most first.
3. Attention count, highest first: sensors that are `stale` or `silent`, plus decoys that are `drifted`, `absent` or `failed`, plus deliveries that are `failing` or `backlog`.
4. Slug, alphabetically.

The server decides the order. The console shows the rows as it receives them and does not sort them.

## Client monitoring page

`/app/clients/SLUG/monitoring` shows one client:

- **Coverage**: the score as a bar and words, and the coverage map with each surface's state, detail and when it was [last touched](#last-touched).
- **Can anyone reach them?**: the last [reach check](#check-reach) and the button for a new one.
- **Sensors**: name, site, state, last seen, mode (network or endpoint) and agent version. Retired sensors are listed as Retired.
- **Decoys**: name, kind (listener or file), sensor, state, when it was last touched and the reason for a failed one.
- **Delivery**: destination, type, scope (organization, client or site), state, pending, delayed, rejected in 24 hours, oldest pending and last test.

Rows that need attention are marked. Apart from **Check reach** the page has no controls.

## The portal

The portal is the `client_viewer` role. It is not a separate product or sign-in: invite a person to a client as a client viewer and they are a portal user.

A user is a portal user (`portal: true` in `GET /api/v1/me`) when every grant they hold is `client_viewer`. An organization role, a site role or a stronger role on any client ends it, including a grant on an archived client.

**What a portal user sees**

- Their client's monitoring page. With one client they land on it; with several they first get the ranked overview of their own clients.
- Their client's incidents and each incident's page, without the Acknowledge and Resolve actions.
- Their client's [sources](sources.md): every address its decoys saw.
- The header shows Monitoring, Incidents and Sources only (and their own account). The client page, onboarding and the destination pages redirect to the landing page.
- The organization's branding (name, colours, logo).

**What a portal user cannot do**

- Change anything. Every API operation that is not a read answers 403 or 404 for a client viewer, on their own client and on any other.
- See another client. A read that names another client answers 404 or an empty list.
- Read their own client's destinations or routing (403). They see delivery health on the monitoring page instead.

**Provider destinations.** On the monitoring page, an organization-scope destination is shown to a client viewer by its type only (for example `slack`), not by the name the provider gave it. Client and site destinations keep their names.

**Their own API tokens.** A portal user can create and revoke API tokens for their own account (`POST /api/v1/me/tokens`, `DELETE /api/v1/me/tokens/{id}`). A token can do no more than its user, so these tokens are read-only too. Accepting an invitation and first-run setup are the only other writes open to them; both depend on a secret token or code, not on the role.

The guarantee covers the whole REST API under `/api/v1`, Operations included: a portal user's client viewer grant reads as a site viewer there, so they can read their own sites' operations data through the API but change nothing, and the console does not show them Operations. The manager has no other pages a signed-in user can open.

## Health history

Once a minute the worker compares every subject's state with the last one it recorded and writes a row for each change: a sensor (`healthy`, `stale`, `silent`), each decoy listener of a reporting sensor (`ok`, `failed`), its packet capture while on (`ok`, `failed`) each destination that carries the client's records or notices (`ok`, `backlog`, `failing`, `idle`), how full each site is (`ok`, `filling`, `full`: see [How much is kept](architecture.md#how-much-is-kept)), and after a [reach check](#check-reach) whether an agent still reaches what it did (`ok`, `lost`), and whether [two agents use one credential](agent.md#one-credential-one-machine) (`twice`, `once`; its subject is `SENSOR/credential`). What nobody watches any more ends with `off` (a destination or a capture that was switched off), `retired` (a sensor) or `removed` (a decoy), which is neither good nor bad. A sensor that never reported and a listener still starting have no state yet. Rows are kept 90 days (**Settings, Health and backups, Health history kept**).

An agent's **Status** tab shows a strip per subject over the last 7 days, oldest on the left, and the list of changes, newest first: `GET /api/v1/clients/{slug}/health-history?days=7&subject=SENSOR` (any role on the client; `days` 1 to 90, at most 500 rows; `subject` narrows it to one sensor with its decoys, or one destination as `scope:name`).

### Health records

The same changes, at the same moments, also go to every place that keeps records: the archive file, Elasticsearch, syslog, Splunk and Sentinel. A site's go where its findings are recorded; the organization's syslog, Splunk and Sentinel destinations follow **Health notices go to**. They are queued and retried as findings are, so a SIEM that was down gets them when it is back. Turn them off with **Health events go to record destinations** (`health.records`).

```json
{"schema": "deceptionfield.health/1", "id": "health-812", "client": "acme", "site": "acme-hq", "sensor": "web-02",
 "observed": "2026-12-22T09:14:00+00:00", "action": "health", "outcome": "failed", "severity": "high",
 "title": "Decoy smb on web-02 is not serving",
 "health": {"kind": "listener", "subject": "web-02/smb", "state": "failed", "previous": "ok", "bad": true}}
```

**Heartbeat.** Nothing here can report that the manager itself is gone. Set **Heartbeat record every** (`health.heartbeat_minutes`, 0 by default) and a record with `health.kind` `heartbeat` goes out at that interval, with how many sensors are reporting; have your SIEM alert when it stops. A destination that was down gets only the latest one.

### Health notices

A change to a bad state (`stale`, `silent`, `failed`, `failing`, `backlog`, `filling`, `full`, `lost`, `twice`) that is still the latest after **Hold before a health notice** (5 minutes by default) sends one notice; the return to a good state after such a notice sends a second. `twice` waits for nothing, and a sensor with [a silence of its own](agent.md#silence) sends its notice when that is over. A restart or a short network blip sends nothing. Notices go to chat, email and webhook destinations: by default the organization's only (**Health notices go to**: `org`), or the client's own as well (`all`), or nowhere (`off`). An organization destination limited to some clients gets notices about those clients only. They go out through the delivery queue, as incident notices do, so a destination that does not answer holds up no other.

A health notice has the shape of an incident notice (`deceptionfield.notice/1`) with `incident.ref` `HEALTH`, the subject as its source, the change as its title, severity `high` for `silent`, `failed`, `failing` and `twice` and `medium` otherwise (`low` for the recovery), and a `health` block: `{kind, subject, state, previous, at}`. It is sent once, outside the delivery queue: a destination that is down misses it (its own delivery state shows that). PagerDuty, Opsgenie and the PSAs get no health notices; syslog, Splunk and Sentinel get the [health record](#health-records) instead.

## Known limits

- **History is per minute.** A state that came and went between two of the worker's passes is not recorded, and the states themselves are the thresholds below. Only health notices and incident notices are sent; there are no trends beyond the 7-day strip.
- **Delivery health reads the delivery table.** Each request counts all of the client's deliveries, with no time limit. This is fine at expected volumes and will slow down on installations with a very large delivery history.
- **A waiting notice's age is the incident event's time.** The age of a waiting notice is counted from when the incident was opened, raised, acknowledged or resolved, not from when the notice was queued. A notice queued late, such as a replay of an old one, shows as `backlog` at once. A waiting record's age is counted from when its observation arrived.
- **The 24-hour window for rejections is fixed**, as are the 90-second, 15-minute and 5-minute thresholds.
