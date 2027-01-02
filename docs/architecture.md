# Architecture

deceptionfield has a manager and one or more sensors. They share nothing but an authenticated HTTP API, so sensors can sit on a different network from the manager.

```
 visitor -> sensor or agent (decoys, decoy files) -> local spool
                                                     |  authenticated batches
                                                     v
 operator -> manager (console and API) <-> PostgreSQL
                  |
              worker -> records: NDJSON file / Elasticsearch / syslog / Splunk HEC
                        notices: webhook / Slack / Teams / email / PagerDuty / Opsgenie / syslog / Splunk HEC / PSA ticket
                        (intel-worker -> TAXII)
                        (ai-worker -> AI provider)
              (cloud-worker <- AWS CloudTrail / Entra sign-in log / GCP audit log)
              enrich-worker <- open geolocation, network and blocklist data
              (fetch-worker -> Tor -> URLs intruders tried to download)
```

## Components

- **Manager** (`deceptionfield manager`): a Django application served by Waitress. It holds sites, placements, sensors, observations, findings and users, and serves the console. All state is in PostgreSQL.
- **Sensor** (`deceptionfield sensor`): a Python process that serves the decoy references defined in the workspace file and records each interaction. It writes to a local SQLite spool first and delivers batches to the manager, so a manager outage loses nothing until the spool limit is reached.
- **Worker** (`deceptionfield worker`): delivers observation records and incident notices to destinations and tracks each delivery so it can be replayed; see [Notices and deliveries](#notices-and-deliveries). It also does the per-minute upkeep: [monthly reports](reports.md), [usage metering](usage-metering.md), [custom detections](detections.md), health history and the [reachability self-test](reachability.md#the-self-test).
- **Intel worker** (`intel-worker`, optional): builds and sends STIX bundles over TAXII.
- **AI worker** (`ai-worker`, optional): generates the incident summaries people ask for and renders the monthly reports that carry an AI narrative, through the organization's AI provider. Only it calls a provider for these: the manager and the worker never do, so no request waits on a provider and a slow one never delays a delivery. It also writes [decoy replies](llm-replies.md) for the manager, which asks for them while a decoy waits, for at most 3 seconds, over the internal `ai` network they alone share; without Compose the manager calls the self-hosted provider itself. See [AI](ai.md).
- **Cloud worker** (`cloud-worker`, optional): polls the `[cloud.*]` connectors, read-only, for uses of honey credentials and accounts. It runs apart from the worker so that a slow provider never delays a delivery; see [Cloud tripwires](cloud-tripwires.md).
- **Enrich worker** (`enrich-worker`, on by default): downloads open data and profiles every source address locally; see [Source enrichment](enrichment.md).
- **Fetch worker** (`fetch-worker`, compose profile `fetch`, which a new install turns on): fetches what an intruder tried to download, through Tor; see [Payload fetching](payload-fetching.md).
- **Backup** (`backup`): a daily backup of the database and the manager's configuration and secrets; see [Backups](backups.md).
- **Canary responders** (optional): `canary-dns` answers the DNS token zone and `canary-smtp` the email tokens; see [Canary tokens](canaries.md).
- **Public entry point** (optional): Caddy with automatic HTTPS (`public` profile) or a Cloudflare tunnel (`tunnel` profile) in front of the token paths, agent sync and downloads; see [Reachability](reachability.md).
- **SSH decoy** (optional): Cowrie in an isolated network. The sensor relays SSH to it.
- **Ingress**: nginx, bound to localhost, in front of the manager and sensor ports.

## Data model

Sites belong to clients; see [Tenancy and roles](#tenancy-and-roles). A **site** has **sensors**, which serve **placements** (a decoy reference at a path on a listener). Interactions become **observations**. An observation that matches a rule raises a **finding**, which keeps a link to its source evidence and the placement history at the time. Findings are grouped into **incidents** (see [Rules and incidents](#rules-and-incidents)); people acknowledge and resolve incidents, and each incident move takes its findings with it. Placement changes are versioned, so a sensor can be rolled back to an earlier revision.

## Rules and incidents

**Rules.** `deceptionfield/rules.py` defines every finding rule: its title, the reason text stored on the finding, a severity (`low`, `medium`, `high` or `critical`), its MITRE ATT&CK technique ids and how its findings group into incidents.

| Rule | Severity | ATT&CK | Grouped by |
|---|---|---|---|
| `restricted-retrieval` | high | T1083, T1213 | peer |
| `expired-reference` | medium | T1213 | peer |
| `restricted-file-opened` | high | T1083, T1005, T1552.001 | host and user |
| `decoy-drift` | critical | T1565.001, T1070.004, T1486 | host and user |
| `canary-token-triggered` | high | T1552, T1213 | peer |
| `decoy-credential-tried` | high | T1110, T1078 | peer |
| `decoy-service-data` | low | T1046 | peer |

The other rules (protocol decoys, decoy hosts and name poisoning, file tokens, web app traps, payloads, and the cloud, identity and AI-agent tripwires) are listed on their own pages; there are 33 in all. A finding stores its rule's severity; the handoff packet carries the severity and the ATT&CK ids.

**Incidents.** An incident belongs to one client and one site and has one source. For a peer rule the source is the socket peer (for a canary, the URL request's peer or the DNS resolver). For a file rule it is the sensor (the agent's host; file events always come from loopback) and the local user the agent saw, or no user. A new finding joins the latest incident of its source while that incident is unresolved and the finding was observed less than 6 hours after the incident's `last_seen`. It reopens a resolved one (actor `system`) when it was observed less than 24 hours after the incident was resolved. Otherwise it opens a new incident. The clock is the observation time, so a late event (one observed before `last_seen`) can still join an incident, or reopen a resolved one, when it arrives; `last_seen` never moves back. An incident's severity is the highest of its findings'.

**States.** Findings and incidents are each `open`, `acknowledged` or `resolved`, with one table of legal moves each (`incidents.FINDING_TRANSITIONS`, `incidents.INCIDENT_TRANSITIONS`): acknowledge an open one; resolve an open or acknowledged one with a reason (`benign`, `expected`, `contained`, `false-positive`, `duplicate`); reopen a resolved one. Anything else is refused. Database check constraints tie each state to its fields (a resolved row has a listed reason, an acknowledged incident has `acknowledged_at`, and so on). People acknowledge, resolve and reopen; a later finding also reopens a resolved incident. A finding moves only with its incident. Each incident move writes an `IncidentMove`, an audit event and a `Review` row per finding it moved.

**Agreement.** After any move or new finding, a resolved incident has only resolved findings and an acknowledged one has acknowledged findings plus open ones that joined after the acknowledge. An open incident has only open findings, with one exception: findings acknowledged before incidents existed keep that state in an incident the upgrade left open, until that incident's first acknowledge or resolve brings them in line.

**Locks.** Ingest takes the site row, then the client row (`FOR NO KEY UPDATE`, so it does not block the audit row an incident move writes), then the candidate incident. Retention takes the site, then the affected incidents, then deletes findings; it deletes incidents left empty and recomputes the others' severity and `opened`. An incident move takes the incident, then its findings, and no site or client row lock.

**Upgrade.** On a database that predates incidents, migration 0028 adds severity to every finding, maps the earlier `reviewed` state to `acknowledged`, and groups every existing finding into incidents in time order.

### Who is behind it

When a finding that can tell joins an incident, `driver.py` weighs what its source did at the site since six hours before the incident, and writes a verdict with its signs on the incident. It rises and never falls. At *very likely* the incident becomes at least high. No rule and no finding depends on it. See [When the attacker is an AI agent](ai-attackers.md).

## Notices and deliveries

Operator documentation is in [Notifications](notifications.md); this section is the model behind it.

**Two subjects.** A `Delivery` is either a `record` (one observation to one destination) or a `notice` (one incident event to one destination). A check constraint ties each kind to its fields, and each kind has its own partial unique index: (destination, observation) for records, (destination, incident, event, sequence) for notices. `sequence` is 0 for `opened`, the rank of the new severity for `raised`, and the incident's reopen count for the others, so each event is queued once per cycle.

**Scopes.** A `DestinationRevision` has a scope: `site` (records), `org` or `client` (notices). A destination is its latest revision per scope, owner and name; its `config` is the approved profile merged with the validated options (`destconfig.merge`), with the options nested under `options`. `ClientRouting` holds a client's mode per notice type.

**Enqueue.** `incidents.attach` (a new or raised incident) and `incidents.move` (acknowledge, resolve, reopen) call `notify.enqueue` inside their own transaction, so a notice commits or rolls back with the change that caused it. Routing (`notify.routes`) is a pure function of the incident, the event, the candidate destinations and the client's modes. A notice stores a snapshot of the incident; the body, with its OCSF Detection Finding (`deceptionfield/ocsf.py`), is built when it is sent.

**Delivery states.** `queued`, `leased`, `written`, `acknowledged`, `delayed`, `rejected`, with one table of moves (`deliveries.TRANSITIONS`) and one writer (`deliveries.move_delivery`): the worker leases queued, delayed or expired-lease rows for 45 seconds; a leased row is written, acknowledged, delayed (due again after a backoff) or rejected; a rejected row can be replayed to `queued`. Check constraints tie the state to the `acknowledged` stamp and the attempt count. A test scans every module for other writes of the state.

**Worker.** Per destination it claims up to 100 due rows (`FOR UPDATE SKIP LOCKED`), commits the lease, sends, then moves only the rows that still carry its lease. It does not claim a notice while an older notice of the same incident to the same destination is still pending. Senders live in `deceptionfield/channels/`; every one checks its endpoint with `deceptionfield/netguard.py` first.

**PSA tickets.** `PsaTicket` is one row per (destination, incident) with states `creating`, `open`, `closed`, `failed` and one writer (`psa.move_ticket`). The `creating` row is committed before any call to the PSA, then locked for the whole exchange (`SKIP LOCKED`; a second worker is delayed). While it has no remote id, every attempt searches the PSA for the incident's marker before creating, which is what makes a crash after the remote create end with one ticket.

**Locks.** Ingest and incident moves insert notices under the locks they already hold (the inserts take only key-share locks on the incident and the revision). Saving a notice destination, requesting a test and setting routing take one advisory lock, because notice names are one namespace across scopes. The worker holds a delivery lease, then the ticket row alone. Retention deletes cascade to an incident's notices and tickets.

**Upgrade.** Migration 0029 adds all of the above.

## Tenancy and roles

Access is organised as Organization, Client, Site. An organization has one mode: `single` (one client, named `default`) or `mssp` (many clients). Switch with `deceptionfield org mode mssp`; adding a second client in single mode is refused.

Roles are granted at one level. Org roles are `mssp_admin` and `mssp_analyst`. Client roles are `client_admin` and `client_viewer`. Site roles are viewer, analyst, engineer and operator. `deceptionfield/access.py` expands every grant into a role per site, and the strongest role wins.

| Grant | Effective role on its sites |
|---|---|
| `mssp_admin` (org) | operator, on every site of every client |
| `mssp_analyst` (org) | analyst, on every site of every client |
| `client_admin` | operator, on the client's sites |
| `client_viewer` | viewer, on the client's sites |
| site role | that role, on that site |

Archiving a client stops it completely. Its sites grant nothing, and its sensors are refused on the wire with the same 403 that a revoked credential gets, so collection stops. Archiving is refused if the client is already archived or if no live client would remain. `client unarchive` reverses it, but in single mode only while no other client is live. Users cannot change anything on an archived client, but the CLI can still remove its grants with `revoke-access`.

A user who cannot see an object gets "not found", never "forbidden", in the [API](api.md).

Administration commands (they act as a system actor and are audited):

```sh
deceptionfield client create SLUG --name NAME
deceptionfield client list [--json]
deceptionfield client archive SLUG
deceptionfield client unarchive SLUG
deceptionfield client quota SLUG N
deceptionfield site create CLIENT SITE
deceptionfield grant USER (--org-role R | --client C --client-role R | --site S --site-role R)
deceptionfield revoke-access USER (--org | --client C | --site S)
deceptionfield org mode single|mssp
```

`enroll NAME SITE` and `user USERNAME SITE ROLE` create a missing site under client `default` only in single mode, and only while `default` is not archived. Otherwise they stop with "Unknown site; run `site create CLIENT SITE` first", so in MSSP mode you create each site under its client before you enroll into it. The site grant that `user` makes is audited like `grant`.

`revoke-access` removes a tenancy grant. The plain `revoke NAME` is unrelated: it rotates a sensor's credential. At least one `mssp_admin` must always remain.

Each command prints one line saying what it changed. A client name cannot be blank, and a client's quota, like a site's, is at least 1. Archiving `default` works but prints a warning: it is the client the install was created with.

All commands follow the same rules for bad input (an unknown site or client, a value out of range, a missing file, an output file that already exists, a `--config` that is missing or not valid TOML): one `error:` line on stderr and a non-zero exit, never a traceback. Set `DF_DEBUG=1` to see the traceback. The long-running services (`manager`, the workers, `sensor`, `canary-*`) keep their tracebacks. `deceptionfield --help` describes every command.

`deceptionfield check` runs Django's system checks, then checks the deployment: unapplied migrations, `destination_profiles` that do not validate, `*_file` secrets and file settings that cannot be read or are empty, and NDJSON folders that do not exist. Each problem is one `problem:` line naming the setting (never its value), and the exit code is 1 if there are any.

### Destinations and clients

> **Warning:** destinations under `[destinations]` in `manager.toml` are install-wide. They receive every client's observation records, whatever the mode. Use them only for a destination that is meant to see all clients, such as the MSSP's own SIEM.

Observation records go to site destinations. In MSSP mode the console's Site destinations page (Operations) offers only `destination_profiles` that carry a `sites` restriction, and it refuses to save an unrestricted one. Site destinations saved before the switch to MSSP stay enabled. Review them after you switch.

Incident notices go to organization and client destinations, edited in the console. A profile with `clients` can be used only for those clients' destinations, and a client's routing decides per destination type whether its incidents also reach the organization's destinations. See [Notifications](notifications.md#routing).

## Audit log

Grants, revokes, client and site creation, archiving and unarchiving, client quota changes, mode changes, token issue and revoke, incident moves (`incident.acknowledge`, `incident.resolve`, `incident.reopen`) and notice destination changes (`destination.save`, `destination.disable`, `destination.probe`, `routing.set`, `delivery.replay`; never a profile's contents) each write an audit event: time, actor, action, client, target and detail. The table is append-only; a PostgreSQL trigger rejects UPDATE and DELETE. Events are readable at `GET /api/v1/audit`.

## How much is kept

Each client has a retention quota (default 1,000,000 observations) on top of the per-site quota. The client quota covers all of the client's sites together. **A new hit is never refused for lack of room** (0.2.5): whoever could fill a site would otherwise be unseen from then on. A full site makes room at once, and a client that is full over all its sites within a minute, at whichever of its sites the least telling hits are: a quiet site is not emptied for a noisy one. Until then the client may hold up to a twentieth more. Each makes room by forgetting old hits, the least important first:

1. hits that raised no finding, oldest first;
2. then those with a low, medium, high and, last of all, critical finding. An incident's repeats go before its first finding, so an incident keeps the hit that opened it for as long as possible.

Hits that were already sent to a SIEM or an archive stay there. The client's **Settings** tab and `GET /api/v1/clients/{slug}/sites` show how full each site is. At 80 percent (`filling`), and when a site starts to forget (`full`), a [health event and notice](monitoring.md#health-history) go out; once a day the audit log says how many hits were forgotten and of what severity (`retention.forget`).

**Keep for a number of days.** A site can also drop hits older than 1 to 3650 days, whether it is full or not: **How long hits are kept** on the client's Settings tab, `deceptionfield site keep SITE DAYS` (`all` turns it off), or `PUT /api/v1/clients/{slug}/sites/{name}/keep`. MSSP admin only and off by default; the worker sees to it all the time (`retention.expire` in the audit log). Age alone decides: hits of an incident that is still open go too, so choose the days with your contracts in mind.

Raise or lower it with `deceptionfield client quota SLUG N` (N is 0 or more). Like the other administration commands it runs as a system actor and writes a `client.quota` audit event that records the old and new values. `deceptionfield quota SITE N` still sets the per-site quota.

On a database that predates clients, `migrate` sets the quota of client `default` to 1,000,000 or the sum of the existing site quotas, whichever is larger. Five existing sites at the 250,000 default therefore give `default` a quota of 1,250,000, and nothing is forgotten because of the upgrade.

## Agent

A Go agent (`deceptionfield-agent`) can stand in for a sensor on a plain host. It enrols once with a single-use token, gets its own credential and sensor record, and then syncs and ships events over the same wire API as the Python sensor, declaring wire contract 1. See [Agent](agent.md).

## Network layout

Compose defines `database`, `wire` and `emulation` as internal networks, with no route out. The ingress joins the external `entry` network and publishes ports on `127.0.0.1`. The workers (`worker`, `enrich-worker`, `intel-worker`, `ai-worker`, `cloud-worker`) also join `egress`, which gives them a route out and publishes nothing: with the `tunnel` service, they are the only processes that reach out, to the destinations, providers and data sources the settings approve. The fetch worker's network is internal too; its only way out is the `tor` service. The manager, the database and the sensor have no route out; the manager reaches the ai-worker's decoy-reply relay over the internal `ai` network, which nothing else joins. Caddy and the tunnel reach the manager over the internal `public` network; `canary-dns` and `canary-smtp` each have a network of their own so they can publish a port. The manager and sensor containers run as an unprivileged user.

## Planned

The [roadmap](roadmap.md) lists what ships today and what comes next.
