# Emergency stop and troubleshooting

## Withdraw a guarded placement

On the trusted Linux site supervisor, identify the exact slot using its private configuration and the active service unit. Create **STOP** inside that slot to withdraw one pack. Create **STOP** in its parent site directory to withdraw all participating guards there. This local control works independently of manager connectivity.

```sh
# Set SLOT to the approved, absolute guard slot directory before running.
test -d "$SLOT" && test -f "$SLOT/state.db" && touch "$SLOT/STOP"
```

Verify the listener has closed, an already-established test connection terminates and the slot audit or service journal records the stop. Preserve the spool, state database, raw evidence and pending deliveries. For ordinary Compose sensor exposure, stop the **sensor** service in the correct project; a signed guard’s STOP file controls only participating guards. For immediate site-wide isolation, use the site's authorized external ingress control as well.

Keep the stop marker in place while diagnosing. Before reactivation, verify integrity, current credentials, signed policy generation/expiry and containment. Recover retained data using the profile-specific procedure. Remove the marker only after the site owner authorizes restart. Recommission from an approved source and inspect its destination receipt.

## Diagnose a missing observation

| Symptom | First check | Next step |
|---|---|---|
| Console does not load | `docker compose ps`; check loopback host, port and proxy state | Inspect bounded manager, ingress and database logs. Resolve the first dependency failure. |
| Console opens but expected site is absent | Current account and selected site | Check the correct local account or OIDC subject and site membership with the administrator. |
| Sensor has a heartbeat but the lure is unreachable | **Fleet** and **Deception → Deployments** | Compare revision, listener state, exposure address, allowed peer and external supervisor receipt. |
| Client received a connection reset | Guard stop, expiry, integrity check, local storage or watchdog result | Inspect its service journal and retained rows. A fail-closed stop can be expected. Revalidate containment before restarting. |
| Client reached the lure but the case queue is quiet | Placement audience, method, outcome, matching exception or authenticated exercise | Search **Investigations → Observations** for the sensor and time. Review rule prerequisites and time skew. |
| Observation exists but no downstream alert | Per-event delivery state, worker, exact remote document and rule | Check permissions, backlog, destination schema and receiver rule execution. Record the first stage without evidence. |
| Backlog grows or the spool is full | Sensor loss counters, disk capacity, destination retry state | Preserve state, repair the failing destination and replay stable IDs. Distinguish rejected traffic from committed events. |
| Restore or migration stops | Specific gate or migration error, package digest and latest external checkpoint | Keep the environment fenced. Resolve the mismatch on the clone before resuming writers. |

For Compose, start with `docker compose logs --tail=80 manager worker sensor collector`. On a systemd guard, use `journalctl -u UNIT -n 80` with the actual unit name. Redact tokens, addresses, customer content and private file paths before sharing. A useful support report includes the application and pack versions, topology, site-scoped synthetic UUID, observed and ingested UTC times, delivery state and a bounded error excerpt.

## Retention and cleanup

Set a hold from the case if the evidence must survive routine retention. From a trusted manager, preview a site policy with `deceptionfield --config manager.toml retention SITE DAYS`. Review eligible observations, active holds, pending work and any open findings affected. Only an authorized retention decision should add `--execute`. Coordinate index, receiver, support-bundle and backup retention separately. Record deletion decisions for restore reconciliation.

[Web stop and replay](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deployment/guard/WEB_CONTAINMENT.md) · [SMB stop and raw archive recovery](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deployment/packs/smb/README.md) · [Backup and restore](https://github.com/ahmadjehad2000/deceptionfield/wiki/Backup-restore-and-upgrades)
