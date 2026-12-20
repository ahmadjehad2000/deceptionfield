# Scale

How much the manager ingests, measured, with the host it was measured on. These are numbers from one run on one machine, not a guarantee; run `scripts/loadtest.py` on your own hardware before you size a deployment.

## What was measured

`scripts/loadtest.py` enrols 50 sensors, each with one HTTP listener and one restricted decoy, then posts batches of 100 events over the real wire API (`POST /wire/events/`) from several threads for 60 seconds, from 5,000 distinct public addresses. **Every event hits the restricted decoy**, so each one raises a finding and joins or opens an incident: the heaviest path ingest has. Real traffic is lighter: most decoy events are scans that raise a low finding or none.

Host: 4 vCPU (Intel Xeon, 2.3 GHz), 15 GB RAM, PostgreSQL 16 on the same host, the manager as one process (`deceptionfield manager`, Waitress) and one worker, no destinations configured, December 2026, 0.2.4rc1.

| Concurrent senders | Events stored a second | Batch latency p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|
| 4 | 295 | 1.32 s | 1.84 s | 1.96 s | 0 |
| 16 | 321 | 4.86 s | 5.68 s | 5.86 s | 0 |

Every accepted event was stored with its finding (38,800 events, 38,800 findings, 4,992 incidents). The database grew to 46 MB.

## What it means

- **About 300 finding-raising events a second, or roughly 25 million a day**, on a small host. Past that, more senders only wait longer: the manager queues, it does not drop. Agents and sensors spool what they cannot send and retry, so a burst is delayed, not lost.
- An agent sends at most 100 events a batch; a busy decoy under a scan sends many small batches. Batch latency is what a sensor waits, not what an analyst sees.
- Deliveries were not part of this run (no destinations). Each destination adds the worker's sending time, which depends on the destination far more than on the manager.

## Sizing guidance

| Install | Suggested host |
|---|---|
| A homelab or one small client | 2 vCPU, 4 GB, 20 GB disk |
| An MSSP with tens of clients | 4 vCPU, 8 to 16 GB, 100 GB disk, backups off the host |
| Hundreds of clients or a noisy internet-facing fleet | A separate PostgreSQL host, see [High availability](high-availability.md), and measure first |

Disk grows with observations kept (retention, and each client's quota) and much faster with packet capture and payload samples on; see [Packet capture](packet-capture.md) and [Research capture](research.md).

## Running it yourself

On a throwaway database (the script enrols sensors and fills the database):

```sh
export DECEPTIONFIELD_CONFIG=/path/to/throwaway/manager.toml
python scripts/loadtest.py prepare --sensors 50 --out sensors.json
python scripts/loadtest.py run --url http://127.0.0.1:18720 --sensors-file sensors.json --seconds 60 --workers 4
python scripts/loadtest.py report --since <the "started" time the run printed>
```

`sensors.json` holds live sensor credentials: delete it afterwards.

Not measured here: several manager processes behind a load balancer, PostgreSQL on its own host, and the console's read paths under load.
