# High availability and recovery

Deceptionfield runs as one Docker Compose stack on one host. This page says what fails how, what you lose, and how to run it with more resilience. There is **no Helm chart and no clustering of the stack itself**: the pieces below are standard PostgreSQL and Docker practice around it.

## What happens when something fails

| Failure | Effect | Data lost |
|---|---|---|
| Manager down | The console is unreachable; token hits are not recorded while it is down | Token hits in that time |
| Manager down, agents and sensors | Agents keep serving decoys and spool events locally (SQLite), then send them when it returns | None until a spool fills (its limit is in the runtime profile) |
| Worker down | Notices and records queue in the database and go out when it returns, in order | None |
| PostgreSQL down | The manager answers 5xx; agents spool as above | As for the manager |
| Host lost | Everything until you restore | Since the last backup |

## Recovery point and time

With the bundled `backup` service alone: **RPO up to 24 hours** (one backup a day, at the hour you set) and **RTO** the time to install on a new host and restore (about 15 minutes for a small install, plus the dump's restore time). See [Backups](backups.md).

To do better:

1. **More frequent dumps.** Set the backup hour and run `docker compose run --rm backup now` from cron every few hours; each run is a full `pg_dump`.
2. **Continuous archiving.** Run PostgreSQL with WAL archiving (for example with `pgBackRest` or `wal-g` to object storage) for an RPO of minutes and point-in-time recovery. Keep backing up `manager/` too: the database is useless without `manager.key`.
3. **A standby.** Run a streaming replica of the database on a second host (`primary_conninfo`, a replication slot). On failure, promote it (`pg_ctl promote` or `SELECT pg_promote()`), point `[postgres] host` in `manager.toml` at it, and start the stack on the second host with the same `manager/` folder. RPO is then seconds; RTO is the promotion plus the stack start.

## Running more than one manager or worker

The processes are built to share one database:

- Sessions are stored in the database, so any manager can serve any request; put them behind a load balancer (there is no dedicated health route yet: check that `/login/` answers 200).
- Settings are cached per process for at most 10 seconds.
- The worker claims deliveries, fetches, reachability tests, PSA tickets and report jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, and the health and sampling ticks take an advisory lock, so two workers do not send the same delivery twice or run a tick twice.

This is how the code is written; running two managers and two workers against one database has not been load-tested here. If you try it, start with a standby worker you can switch on rather than two active ones.

## What to watch

- **Settings, Health and backups** shows every service's heartbeat, the delivery queue, disk space, the certificate and the last backup.
- `/api/v1/feeds/metrics` gives the same to Prometheus; the bundled Grafana dashboard has panels for stale sensors, worker heartbeats and delivery lag ([Feeds](feeds.md#prometheus-and-grafana)). Alert on `deceptionfield_heartbeat_age_seconds > 300` and on `deceptionfield_delivery_lag_seconds > 900`.

## Sizing

See [Scale](scale.md) for measured ingest numbers and the host they came from.
