# Wazuh receiver pack revision 1

The dedicated forwarding image loads the Deceptionfield archive input and both queue settings on its first startup. The previous [default agent experiment](../2.0.2-rc.3/README.md#receiver-qualification) missed 12 of 100 expected alerts. The three fresh-agent runs below loaded the new defaults before receiving any input, with no manual configuration edit after startup. Each run reconciled the archive count, receiver count and all 100 expected native rule 100811 alerts to individual source events.

| Deployment | Indexed / 10,000 | Alerts / 100 | Batch acknowledgement p95 | Observed to finding commit p95 | Observed to Wazuh alert p95 |
|---|---:|---:|---:|---:|---:|
| Manager and worker share two CPUs | 10,000 | 100 | 5.70 s | Unmeasured | 8.18 s |
| Separate one-CPU worker | 10,000 | 100 | 5.29 s | 5.23 s | 10.75 s |
| Separate worker, signed pack build | 10,000 | 100 | 7.50 s | 7.43 s | 13.37 s |

## Methods and limits

- Each run used the same published rc.3 wheel, Wazuh agent/manager/indexer 4.14.10 and PostgreSQL 16.16. One hundred simulated sensors submitted 100 records each over ten seconds on a single host. Each batch contained one restricted GET and 99 HEAD previews. The archive writer and receiver used an internal network with no published ports. [Workload and original harness](../2.0.2-rc.3/workload/README.md)
- The agent started from the new image with only the archive directory mounted read-only. After the vendor entrypoint initialized the agent, the onboard check inspected both installed configuration files. The last run built the agent from the signed ZIP after independent signature and member-hash verification. Generation from a clean source archive at the tagged commit reproduced the exact ZIP bytes.
- In the separate-worker runs, PostgreSQL recorded transaction commit timestamps on the isolated database. Each finding was joined to its source observation using the evidence foreign key. Latency was the finding row's transaction commit time minus the simulated source timestamp. The nearest-rank p95 covers all 100 findings. Each native alert latency uses the original timestamp and Wazuh alert timestamp. HTTP acknowledgement is a separate measurement.
- The delivery worker shared two CPUs with the manager and sender in the first run. The subsequent runs assigned a separate one-CPU limit to the worker, two CPUs to the manager and simulated sender, and one CPU to PostgreSQL. These short runs qualify first-start settings and exact alerts for this workload. The five-second local-finding target was missed in both separate-worker measurements.
- Existing or centrally managed agents require controlled application of the profile and their own readback. The production release decision remains in the [application gate register](../2.0.2-rc.3/acceptance.json).

[Signed pack](https://github.com/ahmadjehad2000/deceptionfield/releases/tag/wazuh-2.0.2-r1) · [Installation, upgrade and reversal](../../deployment/integrations/wazuh-2.0.2/README.md) · [Receipt samples and digests](results.json) · [Tagged-source CI](https://github.com/ahmadjehad2000/deceptionfield/actions/runs/46170057013)
