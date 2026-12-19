# Upgrading from 1.x

deceptionfield was formerly Rusefield. 2.0 keeps the 1.x tables and data and adds to them: `migrate` creates the organization, client, audit and API token tables, and links every site to a client. In-place upgrade tooling for whole installations is planned for the final 2.0 release; until then treat this page as the compatibility reference, and test on a copy first.

## What changed

| 1.x | 2.0 |
|---|---|
| `rusefield` command | `deceptionfield` (the `rusefield` command still works as an alias) |
| `rusefield-verify-update` | `deceptionfield-verify-update` (alias kept) |
| `RUSEFIELD_CONFIG` | `DECEPTIONFIELD_CONFIG` (the old name is still read when the new one is unset) |
| Image name `rusefield` | `ghcr.io/deceptionfield/deceptionfield` |
| Release files `rusefield-VERSION...` | `deceptionfield-VERSION...` for 2.0.0 and later; releases below 2.0.0 keep their old file names and still verify |
| Review a finding: Mark reviewed and Reopen finding on the findings page, a form that posts to `/findings/<id>/review/` | Findings are grouped into incidents; people acknowledge and resolve incidents in the console or the [API](api.md#incidents), and each incident move takes its findings with it. The review form and `/findings/<id>/review/` are removed: a script that posts there gets 404 and must act on the finding's incident instead. See [Findings and incidents](#findings-and-incidents) |
| Exported records (NDJSON, Elasticsearch) | Every record gains one key, `ocsf`: an OCSF Detection Finding, or `null` when the observation raised no finding. No key is removed or renamed. A strict Elasticsearch mapping (`dynamic: strict`) must allow the new key before you upgrade, or records are rejected. See [Deliveries and notices](#deliveries-and-notices) |
| Finding disposition `open` or `reviewed` | `open`, `acknowledged` or `resolved` (the field keeps the name `disposition` in the API, its filter and the handoff packet) |

The database schema changes. New migrations add tables, and they add a required `client` column to sites. Existing tables, columns and migrations are kept, and no 1.x data is removed. Unchanged on purpose: the config file format, sensor credentials and the wire protocol, so 1.x sensors keep reporting to a 2.0 manager. Some stored identifiers still say `rusefield`, such as the `rusefield.handoff/1` schema name. They are persisted data and are not renamed.

## Before you upgrade

1. Back up the database and the sensor spool, enrollment key and manager key ([configuration](configuration.md#backup)).
2. Verify the candidate release before you unpack it or replace anything running. From a clone of the repository:

   ```sh
   deceptionfield-verify-update DIR --trusted-key keys/release.pub --version X
   ```

   Use `keys/release.pub` from the git repository, not only the copy attached to the release. This checks files without installing them. If it fails, keep the healthy installation and do not proceed.
3. Record the current image digest so you can go back.

## Upgrade

1. Stop the manager and workers. Some migrations take a write lock while they backfill. Migration 0028 holds it while it groups every existing finding into incidents, in one pass over the findings in time order; allow for it on a large database. Migration 0029 rewrites and adds constraints to the delivery table, so drain or expect a short lock on a large delivery queue. Migration 0030 builds an index on the observations table; see [Reports and metering](#reports-and-metering).
2. Keep your 1.x Compose project name, Postgres user and database name, and database volume exactly as they are, and change only the `image:` lines to the new image. Do not replace your Compose file with the new `deploy/compose.yaml`: it uses a different project name, volume and credentials, so a stack started from it would come up with an empty database and look like data loss. Then point your Compose file at the new image and set `DECEPTIONFIELD_CONFIG` (or keep `RUSEFIELD_CONFIG`).
3. Run `deceptionfield --config manager.toml migrate`, then start the manager and worker. Then grant `mssp_admin` as described in [Clients and access](#clients-and-access). Do not run `setup`.
4. Check the console: finding, observation and review counts should match your backup, and sensors should report. Every finding now belongs to an incident.

## Clients and access

`migrate` places every existing site under client `default` of organization `default`, in mode `single`. Every existing user keeps exactly their site roles.

After `migrate`, nobody holds the `mssp_admin` role, which is needed to manage clients and access in the console and the API. Grant it to one of your existing users:

```sh
deceptionfield --config manager.toml grant USER --org-role mssp_admin
```

> **Warning:** do not run `setup` on a production 1.x database. `setup` is for new installs. It creates site `north`, sensor `build` and user `operator` if they do not exist, and on an upgraded install those would be new, unwanted objects.

Client `default` also gets a retention quota that covers all its sites together. `migrate` sets it to 1,000,000 or the sum of your existing site quotas, whichever is larger, so ingest does not stop after the upgrade. For example, five sites at the 250,000 default give 1,250,000. To change it later, run `deceptionfield --config manager.toml client quota default N`. The change is audited.

To run several clients, switch to MSSP mode with `deceptionfield org mode mssp`, then add clients with `client create`. Site names stay unique across the install, so prefix them with the client slug. See [architecture](architecture.md#tenancy-and-roles) and the [API](api.md).

> **Warning:** the `[destinations]` in your config file are install-wide. Every client's observations go to them, so they suit only a destination that should see all clients, such as your own SIEM. In MSSP mode the Destinations page accepts only profiles restricted with `sites`. Site destinations that already exist stay enabled when you switch, so review them. Incident notices have their own organization and client destinations; see [Notifications](notifications.md).

## Findings and incidents

Migration 0028 changes how findings are worked:

- **Severity.** Every finding gets its rule's severity. A finding whose rule 2.0 does not define (none should exist) gets `medium`, and the migration log names the rule.
- **Disposition.** `open` stays `open` and `reviewed` becomes `acknowledged`, on findings and on their review history. Any other value becomes `open`, and the migration log says how many and which value. 1.x review reasons ("Expected activity" and the others) stay on the review history as they were.
- **Incidents.** Every finding is placed in an incident by the same rule as new findings, walking the findings in observation order. No 1.x finding counts as resolved, so the migration never reopens one. An incident is `acknowledged` only if every one of its findings was reviewed in 1.x; if only some were, the incident is `open` and those findings stay `acknowledged` until its first acknowledge or resolve. The migration writes no audit events; it logs how many incidents it made.
- **Reverse.** Migrating back below 0028 maps `acknowledged` and `resolved` back to `reviewed` (resolve reasons are lost), and drops severity and incidents.

## Deliveries and notices

Migration 0029 makes delivery states explicit and adds incident notices:

- **Delivery states.** The six states 1.x wrote are kept as they are: `queued`, `leased`, `written`, `acknowledged`, `delayed`, `rejected`. A delivery in any other state (none should exist) becomes `rejected` with the reason `Unknown state before 0029`, and can be replayed. To satisfy the new constraints, an `acknowledged` delivery without an acknowledged time gets its due time as that stamp; a delivery in another state loses a stray stamp; a finished delivery (not `queued` or `leased`) with 0 attempts gets 1. Each of these is logged as `0029: <n> deliveries ...` with its count; an install that 1.x ran normally logs none.
- **Destinations.** Every existing destination revision becomes site scope, with empty options. Site destinations and `[destinations]` keep working unchanged.
- **Incidents.** Every incident gets a `uid` (a UUID), used as the OCSF finding id and in PSA ticket markers.
- **New.** Notice deliveries, organization and client destinations, client routing and PSA tickets start empty. Nothing is sent to anyone until you add a notice destination. No notice is queued for incidents that already exist; the next event of an incident (a raise, acknowledge, resolve or reopen) is the first one sent.
- **Records.** Records sent after the upgrade carry `ocsf`, including replays of older deliveries, because a record is built when it is sent.
- **Reverse.** Migrating back below 0029 works only while no notice delivery and no organization or client destination exists: delete notice deliveries, then the test results (probes) of organization and client destinations, then those destinations. A reverse that meets one of them fails cleanly and changes nothing. State changes made by the forward migration are not undone.

## Reports and metering

Migration 0030 adds [usage metering](usage-metering.md) and [monthly reports](reports.md):

- **New tables.** Two: the usage days (one row per client and day) and the client reports (one row per client and month, holding the PDF once rendered). Both start empty.
- **Index.** It adds an index on the observations table (`ingested`, `sensor`), which the worker uses to count a day's events. The index is built in the ordinary way, not concurrently: ingest waits while it is built, for a time proportional to the size of the observations table. Sensors spool meanwhile and deliver afterwards. Run the migration with the manager stopped, as step 1 of [Upgrade](#upgrade) says.
- **No usage from before the upgrade.** Metering starts when the new worker first runs. Earlier days are not rebuilt, so the month of the upgrade stays incomplete in the export.
- **Reports.** The worker queues last month's report for every client that was added before that month ended. Such a report covers incidents from before the upgrade, and its usage section reads "No usage was measured". Client `default`, which an upgrade from 1.x creates, is added at the upgrade, so its first report is the one for the month of the upgrade. That report counts every incident migration 0028 made from 1.x findings, whatever their age, because a report counts incidents by when the manager created them.
- **Dependencies.** The manager now needs `reportlab`, which brings `pillow`. The published image and wheel include them; an install from source gets them from the lock file.
- **Reverse.** Migrating back below 0030 drops both tables, with every stored report and usage day, and the index.

## Roll back

Migrations stay in place when you roll back. Do not assume an older binary works against a newer schema.

> **Warning:** after this upgrade's `migrate`, a 1.x binary cannot create sites, because every site now needs a client and 1.x does not set one. To go back to 1.x, restore the database backup you took before the upgrade. Anything recorded after the upgrade is lost unless you export it first.

Before you switch back to an older version:

1. Stop approvals, and finish or preserve the delivery queue.
2. Revert authored manifests to revisions the older version understands.
3. Let every sensor spool that holds events from the newer version drain through the newer manager. Confirm the acknowledgements before you switch binaries.
4. Keep the database backup taken before the upgrade. Going back to 1.x means restoring it, as the warning above explains.

Then restore the former image and original configuration. If compatibility cannot be established, restore the backup into an isolated database before switching traffic. Explicitly select and verify the previous release before recovery.
