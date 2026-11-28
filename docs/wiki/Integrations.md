# Integrations

Use the [connector setup and commissioning guide](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/docs/INTEGRATIONS.md) for Wazuh, Elastic, signed webhooks, Jira Cloud and Google Cloud Admin Activity. It includes the signed receiver contract, site scoping, exact readback commands and a recovery procedure for ambiguous delivery.

Fresh dedicated Wazuh forwarders can use the [signed receiver pack](https://github.com/ahmadjehad2000/deceptionfield/releases/tag/wazuh-2.0.2-r1). It configures both queues and the monitored JSON file on first startup. The [installation guide](https://github.com/ahmadjehad2000/deceptionfield/tree/main/deployment/integrations/wazuh-2.0.2#dedicated-forwarder-installation) covers existing agents, readback and reversal.

The rc.3 receiver qualification found independent queue limits in the Wazuh agent's log collector and forwarding buffer. The tested receiver settings, commissioning checks and reversal steps are in the [Wazuh load profile](https://github.com/ahmadjehad2000/deceptionfield/tree/main/verification/2.0.2-rc.3/wazuh-agent).

## Prove a new route

1. Confirm the destination owner and the site authorized to send there. Prepare a synthetic restricted interaction and record the site, sensor and expected detection rule.
2. Open **Integrations** and inspect the selected destination revision and credential health. Apply only the approved target and restart the worker if installation-owned configuration changed.
3. Trigger the interaction. In **Investigations**, copy the source observation UUID and finding reference. Check the per-destination delivery state.
4. Query the receiver using its own read-only identity. Match the exact UUID, site and sensor; for detection, also match the rule ID, actual alert and its source. For Jira, match the issue identity and verify that replay did not create another issue.
5. Retain the local and remote IDs, timestamps, configuration revision and versions. Assign someone to revalidate after certificate, rule or mapping changes.

[Wazuh installation](https://github.com/ahmadjehad2000/deceptionfield/tree/HEAD/deployment/integrations/wazuh-2.0.2) · [Elastic installation](https://github.com/ahmadjehad2000/deceptionfield/tree/HEAD/deployment/integrations/elastic-2.0.2) · [Troubleshooting](https://github.com/ahmadjehad2000/deceptionfield/wiki/Emergency-stop-and-troubleshooting)

[Microsoft 365 and Azure audit collectors](https://github.com/ahmadjehad2000/deceptionfield/wiki/Microsoft-cloud-honeypots)
