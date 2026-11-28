# Deceptionfield 2.0.2-rc.3 qualification

**Signed release candidate. Production promotion remains blocked.** The [release](https://github.com/ahmadjehad2000/deceptionfield/releases/tag/v2.0.2-rc.3) packages commit [08152c7](https://github.com/ahmadjehad2000/deceptionfield/commit/08152c74e4ed52967fde6eac7b8f3cf7c06ce765). These results apply to the exact wheel in the [signed manifest](artifacts.json). The registry distinguishes mandatory production gates from passing checks on the local reference topology. [Machine-readable gate register](acceptance.json)

## Repairs and operator impact

| Area | Former behavior | Result |
|---|---|---|
| Evidence retention and restore | A raw observation with no delivery could reappear in a restored database without changing the old security registers. Retention printed a summary without a persistent execution receipt. | Site, cutoff, database role and the actual deleted-row count now commit with the deletion. A rollback test preserved the evidence when auditing failed. In a real PostgreSQL 17.12 dump/restore, the pre-deletion clone returned **hold** and the post-deletion clone matched all 41 registers. A selective row-restoration test kept the newer receipt and still triggered a hold. [Restore decisions](restore.json) |
| Fleet changes | The group command could print an individual target's requested revision before a failure rolled back the entire group. Group membership or desired state could also change after an operator reviewed it. | The preview names the sensors and their current generations and revisions. The digest binds the membership and manifest. In the installed CLI, a reviewed two-sensor change committed once. An obsolete digest returned an error and printed zero success lines. A revoked sensor remains ineligible for application even if listed in a preview. [CLI result](fleet.json) |
| Evidence access | Production acceptance lacked a cross-role, multi-path revocation result. | Viewer, analyst, engineer and operator each read six permitted resource paths. After membership removal, all six returned 404 in the same logged-in session. Another site's role provided no access or sensor-list entry. The covered paths include the case packet, underlying observation and deployment APIs. [Access matrix](authorization.json) |
| Upgrade and supply chain | rc.2 and rc.3 share Python package version 2.0.2. | Use a fresh environment and an approved manifest digest. Migrating the published rc.2 database preserved all 12 tested tables and their identities. A repeated migration found no pending work. The installed wheel passed 110 application tests and four shift-removal tests. Seven distribution files reproduced byte for byte. [Upgrade](upgrade.json) · [Integrity](integrity.json) · [Hosted CI](https://github.com/ahmadjehad2000/deceptionfield/actions/runs/46167695498) |

## Manager capacity

Ten sites and 100 simulated sensors submitted v2 restricted document reads. At 1,000 scheduled events/s for ten seconds, both runs acknowledged all 10,000 observations with zero producer skips. At batch size 50, p95 from client submission through the commit acknowledgement was 45.9 ms. At batch size 100 it was 67.5 ms. The manager creates the finding in the acceptance transaction. These timings bound simulated wire-to-commit latency; a deployed sensor also incurs local acquisition and spool delays.

At the 5,000/s, 60-second burst, the 50-event batch run acknowledged 224,000 of 300,000 scheduled inputs. The 100-event batch run acknowledged 283,200, or 4,698.9/s including drain. Each acknowledged event reconciled to one observation, envelope, finding and pending delivery. The producer skipped the remaining inputs at its concurrency limit or after a missed dispatch interval. The test did not establish 5,000/s sustained capacity or a monthly service level. [Batch 50](load-final-50.json) · [Batch 100](load-final-100.json) · [Hardware, workload and commands](workload/README.md)

## Receiver qualification

Both test paths scheduled 10,000 observations across 100 authenticated simulated sensors. One percent represented restricted retrievals. Readbacks matched the source event to the actual native rule. The receiver test records offered load, ingress drain time, receiver visibility and detection latency independently. A missing alert leaves the all-input p95 undefined. [Timing and receiver receipts](receivers.json)

| Receiver and allocation | Indexed / 10,000 | Native alerts / 100 | Commit acknowledgement p95 | Native alert p95 |
|---|---:|---:|---:|---:|
| Elastic Security 8.17.10 | 10,000 | 100 | 0.04 s | 15.62 s |
| Wazuh 4.14.10, defaults | 8,826 | 88 | 4.34 s | Incomplete |
| Wazuh, larger collector queue only | 8,428 | 85 | 0.80 s | Incomplete |
| Wazuh, both queues sized, one application CPU | 10,000 | 100 | 6.45 s | 19.82 s |
| Wazuh, both queues sized, two application CPUs | 10,000 | 100 | 4.16 s | 12.63 s |

The two-CPU Wazuh profile allowed one CPU for PostgreSQL. Both queues and their effective settings were checked after the agent restart. The p95 values measure the ten-second offered workload and its drain. The [Wazuh receiver profile](wazuh-agent/README.md) includes configuration, readback and reversal.

## Remaining production dependencies

- Live Jira case sync and GCP audit collection require designated test projects. Microsoft 365 and Azure need a designated sandbox and provider records traced to native alerts.
- The single-host restore rehearsal closes a retention defect. Independent-host failover, measured disaster RTO/RPO, recovery of keys and storage, and secure rejoin remain open.
- Complete fleet progression and rollback, placement distribution and cleanup, all tenant access paths, cross-store privacy controls, representative accessibility and independent analyst acceptance remain open.
- The owner excluded the 72-hour disconnected run. Extended buffering carries no measured claim. The benchmark input was a short burst, and the receiver readings cover the declared mix and topology only.

[Full release scope](../../docs/RELEASE_STATUS.md) · [Installation and migration](../../docs/OPERATIONS.md)
