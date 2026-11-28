# Wazuh detection pack 2.0.2

This downstream pack targets Wazuh agent, manager and indexer 4.14.10 with Filebeat 7.10.2. It uses the built-in JSON decoder. It is a separate installation from the Deceptionfield wheel. The dedicated file is a trusted input. Only the approved manager worker may write it, and only the authorized, enrolled agent may collect it. Keep it outside decoy filesystems.

| Rule | Level | Required observation |
|---|---:|---|
| 100810 | 3 | Agent-collected Deceptionfield record on the dedicated file with valid site, sensor and UUID |
| 100811 | 7 | GET served for a restricted placement with a local finding reference |
| 100812 | 9 | A restricted isolated credential was accepted with a local finding reference |
| 100813 | 8 | Samba recorded a read of the restricted synthetic file with a local finding reference |

Storage and access interests are inferred from the local placement revision. Check authorized activity, commissioning records and the timeline before attributing intent. HEAD, public GET, a credential challenge and an opened directory remain general observations. The SMB alert covers a configured service on an internal placement. It cannot establish that a person was internal or how the share was discovered. Scanner exceptions can prevent a retrieval finding. A credential use receives its own finding independently of a preview exception. Alert levels express triage priorities for this pack.

## Dedicated forwarder installation

The 2.0.2 receiver pack revision 1 builds a dedicated Wazuh 4.14.10 Linux forwarding agent with both tested queue sizes and the JSON archive input enabled at first startup. The application wheel stays at Deceptionfield 2.0.2. Use the [signed receiver pack](https://github.com/ahmadjehad2000/deceptionfield/releases/tag/wazuh-2.0.2-r1) or this complete directory as the build context.

On a Linux Docker host, verify the downloaded ZIP signature with the independently trusted Deceptionfield release key, then unpack it and build from inside the extracted directory.

```sh
openssl pkeyutl -verify -pubin -inkey /trusted/release.pub -rawin \
  -in deceptionfield-wazuh-2.0.2-r1.zip -sigfile deceptionfield-wazuh-2.0.2-r1.zip.sig
unzip deceptionfield-wazuh-2.0.2-r1.zip
cd deceptionfield-wazuh-2.0.2-r1
sha256sum -c SHA256SUMS
docker build -f Dockerfile.forwarder -t deceptionfield-wazuh-forwarder:2.0.2-r1 .
```

In the dedicated agent's deployment, use the image you built. Keep the existing authorized manager address, enrollment settings, site identity and credential storage. Mount the archive directory read-only at `/var/log/deceptionfield` so rotation remains visible. The image supplies `ossec.conf` and `local_internal_options.conf` through the official image's configuration mount directory. A site mount at the same paths overrides those files. For a new agent, omit those mounts. For a customized agent, stage and review its configuration first as described below. Install the manager rule and scoped reader from the installation steps.

After enrollment, run this against the running agent and then commission an actual event through the index and native rule. The check reads the local files after the vendor entrypoint has applied them. Centrally managed overrides, delivery throughput and alert outcomes require effective-policy review and end-to-end readback.

```sh
docker exec "$AGENT_CONTAINER" python3 /opt/deceptionfield/agent_profile.py check /var/ossec/etc
```

For a customized **dedicated** forwarding agent, run `python3 agent_profile.py stage /path/to/agent/etc /private/staged-agent-etc` on a protected configuration host. It reads the two source files, preserves unrelated configuration semantically, and prepares both files for review. Back up both originals, compare the staged files and apply them through the agent's normal configuration manager with its required ownership and permissions. Check effective central policy, restart through the site's change procedure and run the local check and native commissioning. To reverse, restore the previous image and both configurations with the same enrolled identity, then recommission. Only one instance may use that identity at a time.

The measured profile uses a 16,384-event collector queue, a 16,384-event agent buffer and a 1,000 events/s forwarding limit. The qualified Deceptionfield manager and worker shared two CPUs and PostgreSQL had one CPU. Other agents, workloads or receiver allocations require their own measurement.

## Installation

1. Verify the directory against `SHA256SUMS` and the artifact digest approved by your release authority. Inspect existing local rule IDs for conflicts. Use one intended rules branch per collection path. An older site-specific rule can win on matching records when two independently rooted sets overlap. The supplied legacy customer rule remains available separately.
2. Give the manager worker exclusive write access to its archive on durable storage with stable file identity and directory fsync support. Give the approved Wazuh agent read-only access at `/var/log/deceptionfield/observations.ndjson`. The dedicated image already includes the `localfile` stanza from `agent-localfile.xml`. For a manually managed receiver include it once. The rule accepts authenticated remote-agent location strings in the documented `(agent-name) any->path` form. A different address-enrollment mode or collection path requires a reviewed location predicate and a new qualification.
3. Install `deceptionfield_rules.xml` under the manager's `/var/ossec/etc/rules/` using the existing file ownership policy. Run `/var/ossec/bin/wazuh-analysisd -t` and require exit zero before restarting through the normal Wazuh change procedure. Apply and restart the agent only after its local configuration is validated. Retain the previous local rules file for reversal.
4. Configure the NDJSON destination and reader using `reader.example.toml`. Include only authorized site identifiers under `soc_context_sites`. This adds the trusted placement audience and local finding reference. Keep the password outside the configuration file. Grant the reader search access to the authorized alert indices, constrained by site and agent, with source access to `agent.id`, `rule.id`, `data.event_id`, `data.sensor` and `data.site`. Use an approved CA and verified TLS. The isolated qualification used a read-only lab reader across its single synthetic index.
5. Run a controlled restricted GET, isolated credential use or synthetic SMB read. Preserve the manager event UUID, site, sensor, placement, deployment revision and local finding ID. In the delivery detail, request exact readback. For an independent query, filter the same five fields with exact terms. A query for rule 100810 does not verify a behavioral rule. Require exactly one matching hit. Record its `_index`, `_id`, alert `id`, `timestamp` and decoder. Inspect the matching `alerts.json` line on the Wazuh manager. Review Wazuh agent health and Filebeat output separately when a correct local rule alert has no index hit.
6. Confirm a HEAD preview yields only 100810. Run the supplied `qualification/wazuh_rule_corpus_202.py` on a named disposable manager to check representative benign, malformed and oversized-field inputs. Qualification includes a 1,024-character extra value. Larger messages, other agent location formats, extra downstream incident automation and multitenant reader policies have their own limits.

The exact reader rule mapping requires a 2.0.2 wheel containing migration 0027 and the corresponding receipt logic. Earlier packages can read one explicit rule per reader. Raw observations and local findings stay in the database. File acceptance, indexed visibility and intended rule detection each need their own receipt.

## Repair and retirement

The agent and Filebeat can lag while the producer's file is already durable. Before replaying a failed delivery, reconcile the source event UUID and exact five-field index query. If multiple documents share those fields, preserve both alert and document IDs and investigate the sender or external replay. A generic positive search alone does not count duplicates. Follow the archive recovery runbook to rotate, recover a held earlier append, or admit an isolated restore.

For removal, stop new exports, preserve or drain pending deliveries, and retain the source archive under policy. Remove only this pack's approved collection stanza and rule file. Revalidate the receiving configuration before its controlled restart. Historical alerts, raw observations, case and audit records remain subject to their retention policy.
