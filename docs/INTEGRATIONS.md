# Connect a destination and prove delivery

Start with one private test site, one synthetic placement and one destination whose owner has approved the test. Save the source UUID, revision, site and sensor. A queued job, a receiver acknowledgement, an exact query result and a downstream rule alert are four different results. Record which ones you actually observed.

## Wazuh and Elastic

| Destination | Install and configure | Acceptance evidence |
|---|---|---|
| Wazuh | Build the dedicated forwarding image from the signed Wazuh pack and install the manager rule. Existing agents can stage the two configuration files using the same pack. Give the worker exclusive write access to the NDJSON file and a separate reader access to the expected agent, site and rule. The supplement targets Wazuh 4.14.10 with Filebeat 7.10.2. | Match site, sensor, event UUID, Wazuh agent and actual rule ID to a query-visible alert. **written** alone means local archive append. [Wazuh pack, version and repair steps](../deployment/integrations/wazuh-2.0.2/README.md) |
| Elastic | Install the pipeline and index template before creating the source index. Configure a site-approved writer and deploy the three detection rules in the intended Kibana space. The supplement targets Elasticsearch and Kibana 8.17.10. | Match the exact indexed event and the native Security alert’s ancestor and rule. Preserve the alert verifier’s separate receipt. [Elastic installation and independent alert verification](../deployment/integrations/elastic-2.0.2/README.md) |

A global `[destinations.NAME]` route can receive observations from every site on the manager. An enrichment setting such as `soc_context_sites` controls fields, not recipients. Use a site-scoped approved profile or an appropriately isolated manager when sites have different recipients. After changing file-based profiles or secret references, restart the affected workers and inspect the current site destination revision in **Integrations**.

For a searchable route, request readback from the trusted manager and allow its worker to run. Replace the capitalized arguments with the values from **Evidence**.

```sh
deceptionfield --config manager.toml receipt SITE DESTINATION SENSOR EVENT_UUID --request
deceptionfield --config manager.toml receipt SITE DESTINATION SENSOR EVENT_UUID
```

## Signed webhook

Register a site-specific allowlisted HTTPS endpoint in the private manager configuration. The signed-webhook contract uses a numeric IPv4 address, an exact path, a single approved site and verified TLS. For a private RFC1918 destination explicitly set the matching `private_ip`. The receiver’s certificate must validate for the configured address. Example with a reserved **private lab address** and file references only:

```toml
[destination_profiles.lab-inbox]
type = "signed-webhook"
sites = ["sandbox"]
url = "https://10.20.30.40/inbox"
private_ip = "10.20.30.40"
ca_file = "inbox-ca.pem"
key_file = "inbox-hmac.key"
```

Provision a random 32-byte signing key encoded as 64 hex digits in a restricted file. Share it separately with that receiver. In **Integrations**, save the approved profile as a named destination for **sandbox**. At the receiver, verify the scoped signature, timestamp and idempotency key, persist the receipt before responding, then return HTTP 204 with matching `Idempotency-Key` and `X-DF-Receipt-SHA256`. Test a dropped acknowledgement in an isolated inbox and check that replay preserves one logical receiver record. [Receiver contract](../deceptionfield/webhook_contract.py)

## Jira Cloud case synchronization

Define `[jira_sites.SITE]` with the approved Jira tenant `host`, `cloud_id`, `project`, `issue_type_id`, integration account `email` and restricted `token_file`. Limit the account to searching, reading and creating the required issue type in that project. Open an authorized finding and use the Jira case control. Record the remote issue key, its identity marker and status. The manager owns the local finding and case workflow; Jira owns the remote issue status. If submission is ambiguous, inspect the existing remote marker and reconciliation state before requesting creation again. Customer-specific acceptance needs an authorized Jira project. [Jira worker and identity checks](../deceptionfield/jira.py)

## Google Cloud identity context

The collector reads Admin Activity from an explicitly bound project. Grant its dedicated identity only the required Logging read access for that project, confirm the intended audit source is present and supply a short-lived access token in a restricted file. Use the site’s real, authorized project and an explicit historical UTC start.

```sh
python -m deceptionfield.gcp_audit --config manager.toml --site SITE --project PROJECT bind --start 2026-01-01T00:00:00Z
python -m deceptionfield.gcp_audit --config manager.toml --site SITE --project PROJECT collect --token-file /protected/logging.token --pages 5
python -m deceptionfield.gcp_audit --config manager.toml --site SITE --project PROJECT status
python -m deceptionfield.gcp_audit --config manager.toml --site SITE --project PROJECT events --insert-id PROVIDER_INSERT_ID
```

Use a start time within the project’s retained window. Compare the exact insert ID from authorized test activity to the collected row. Check source freshness, token expiry and retry time before advancing a checkpoint. A supplied JSON fixture exercises parsing only. Live Google Cloud acceptance depends on a project designated for commissioning.

## Repair an incomplete route

Inspect the per-event delivery state and attempt history. Resolve expired credentials, denied scope, versioned mappings, missing CA trust, quota limits or a stale destination revision first. Preserve rejected data and stable IDs. Reconcile an ambiguous remote write before replay. For certificate errors, correct the approved trust chain. For archive rotation, retain the previous file until `accept-archive-rotation` validates the predecessor and empty replacement. Never clear a backlog merely to make the dashboard quiet.
