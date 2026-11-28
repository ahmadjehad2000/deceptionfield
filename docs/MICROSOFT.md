# Register and investigate Microsoft cloud placements

This source extension connects a restricted SharePoint document, a private Azure blob or a disabled Microsoft Entra test identity to a Deceptionfield site. The manager polls provider audit APIs and queues findings for the site's existing destinations. Provider audit records can arrive after the interaction. A successful poll establishes access to the source. Commission each placement with a matching provider event and a separate downstream alert receipt.

**Qualification.** Local tests use synthetic provider records. The Wazuh 4.14.10 rule engine evaluated the four behavioral rules and seven benign alternatives. The Elastic queries have offline predicate tests. A live Microsoft tenant, Azure Storage diagnostic path and Kibana detection run remain qualification dependencies for this extension. Use the rc.2 wheel and matching source archive. The wheel includes the collector and database migration. The source archive includes sandbox helpers and receiver rules.

## 1. Prepare an approved sandbox

Use a dedicated tenant and a named owner. Obtain authorization for the exact subscription, site, storage account or identity to be used. Keep the operator's provisioning session separate from the **read-only collector** identity. Scope credentials, workspace retention, SIEM routing and analyst access to the intended recipients. A tenant-wide provider permission can expose unrelated audit events to the collector process even when it retains only events matching one placement.

| Placement | Provisioning prerequisites | Collector prerequisites |
|---|---|---|
| SharePoint | Existing private SharePoint Online document library and folder in the designated tenant. Review inherited permissions, guests, external links, and service accounts before placing the file. Provisioner needs Graph write access limited to that site where supported. | Unified auditing enabled, active Management Activity API subscription for `Audit.SharePoint` under the collector application, and admin-consented Office 365 Management APIs `ActivityFeed.Read` application permission. The poller reads an existing subscription. [Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference) |
| Blob | Private endpoint and DNS for the sandbox account, disabled blob public access, disabled public networking, HTTPS-only transport, private pre-existing container. Scope ARM Reader to the account and Storage Blob Data Contributor to the container for the provisioner. | Send blob service `StorageRead` diagnostic logs to an approved Log Analytics workspace in resource-specific mode (`StorageBlobLogs`). Grant query access to that workspace/table. An account control-plane Activity Log cannot report individual blob reads. [Blob monitoring](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage) · [Table schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs) |
| Entra | Dedicated managed `.onmicrosoft.com` sandbox domain with no role, app, group or license assignment policies that would select the new user. An approved sandbox directory operator needs authority to create, read, check relationships, and later delete this ordinary user. No standing directory writer belongs on the manager. | Graph application `AuditLog.Read.All`, admin consent, tenant entitlement for sign-in log API access, and retained user sign-in logs. Review delegated vs application requirements before provisioning. [Sign-in logs](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0) · [Create user](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0) |

The [sandbox helper](../deployment/microsoft/sandbox.py) runs on a **private Linux operator host** with Python 3.12, HTTPX, an authenticated Azure CLI session for AzureCloud, and valid TLS trust. It consumes the selected subscription explicitly, validates the returned tenant, and uses resource-specific tokens. It makes no changes to audit, consent, IAM, firewalls, diagnostics, groups, licenses or sharing links. Have the relevant administrator verify these prerequisites separately.

## 2. Create and read back one object

Copy a [SharePoint](../deployment/microsoft/sharepoint.example.json), [Blob](../deployment/microsoft/blob.example.json) or [Entra](../deployment/microsoft/entra.example.json) configuration into a private local directory. Replace every sample identifier, keep a single placement per file, and run from the source distribution root.

```sh
umask 077
install -d -m 700 "$HOME/df-sandbox"
# Save the reviewed configuration as $HOME/df-sandbox/profile.json.
cfg="$HOME/df-sandbox/profile.json"
receipt="$HOME/df-sandbox/placement.json"
helper=deployment/microsoft/sandbox.py
python "$helper" plan --config "$cfg" --receipt "$receipt"
# Read the marker from the plan and compare the saved config with your approval.
python "$helper" create --config "$cfg" --receipt "$receipt" --approve "$MARKER"
python "$helper" inspect --config "$cfg" --receipt "$receipt"
```

SharePoint uses a new randomized filename, an upload session with conflict handling set to fail, and a readback of the site and list item GUIDs. The Azure blob is a synthetic text file created with `If-None-Match: *`. Its receipt contains the binding and creation ETag. The Entra user is created with sign-in blocked and a freshly generated, discarded password. The helper checks the exact user object ID, UPN, disabled status, lack of licenses, direct memberships, owned directory objects, and app role assignments. It creates no sign-in material for distribution. Separately review Azure RBAC, eligible/PIM assignments and dynamic assignments with the sandbox administrator. [SharePoint IDs](https://learn.microsoft.com/en-us/graph/api/resources/sharepointids?view=graph-rest-1.0) · [Upload session](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0)

Reuse the **same receipt** when repeating a step. A ready placement is read back again. A `creating` receipt means the create response is uncertain. Preserve it, inspect the provider audit trail for its marker, and have the owner reconcile before further writes. A different filename or fresh plan could create a second object. The marker and journal rely on the operator host's access controls. Protect receipt backups there and keep client secrets in a separate secret store.

## 3. Register and poll from the manager

Configure one host-managed profile per cloud object. The example uses placeholders. Populate the binding fields from `inspect`; the collector application is a separate identity from the operator. For Blob use `kind = "blob"` and `workspace`, `resource_id`, `blob_url`; for Entra use `kind = "entra"` and `object_id`, `upn`. Use the exact HTTPS blob URL without a SAS token or query string.

```toml
[microsoft.sandbox-document]
kind = "sharepoint"
site = "lab"
owner = "sandbox-owner"
tenant = "<sandbox-tenant-guid>"
client_id = "<collector-application-guid>"
secret_file = "secrets/collector-client-secret"
site_id = "<SharePoint-site-collection-guid>"
item_id = "<listItemUniqueId-guid>"
```

Apply the manager migrations using its normal installation procedure. Register only after the site exists. Restrict manager-host CLI access to trusted operators. Keep the application secret file outside the repository, readable only by the collector service. To rotate, temporarily overlap provider secrets, atomically replace the file, confirm a successful poll and retire the old secret.

```sh
deceptionfield --config manager.toml microsoft register sandbox-document
deceptionfield --config manager.toml microsoft status sandbox-document
deceptionfield --config manager.toml microsoft poll sandbox-document
```

Schedule repeated `poll` invocations on the manager host. A call processes a bounded provider page or time window. Continue while pages are pending and honor provider backoff. Monitoring starts at registration; a new immutable profile is required for another object. Preserve the profile, manager database and provider-side audit retention through recovery. Monitor checkpoint time separately from last matching activity. An empty successful window can mean nobody touched the object. A stale or failed checkpoint means collection coverage is uncertain. For 401/403 check tenant, resource audience, consent, workspace/table scope and secret expiry. For missing rows check audit source configuration, object IDs, provider delay and retention. Record expired provider windows as gaps. [Azure Monitor authentication](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api)

## 4. Commission, investigate and route

With permission, download the synthetic file in the approved SharePoint library, read the private blob with an approved reader, or arrange one blocked sign-in event through the sandbox identity owner. Audit a benign file preview or properties request alongside the positive sample. Keep the decoy account blocked throughout. A successful Entra sign-in on a registered blocked object needs immediate identity-owner investigation; exercise its rule using synthetic records. The helper makes no login attempts.

| Manager rule | Provider evidence | Interpretation |
|---|---|---|
| `ms-sharepoint-download` | `FileDownloaded` for the registered tenant, site and list item GUID | A matching download. A preview or ordinary access remains a separate observation. Review sync clients and sanctioned readers. |
| `ms-blob-read` | `GetBlob` with HTTP 200/206 on the registered account and blob | Full or range retrieval. Inspect reader identity and approved jobs. Properties and denied reads receive no read finding. |
| `ms-entra-attempt` | Failed sign-in for the registered **object ID** | An unsuccessful authentication event. Automated clients and incorrect configuration are possible. A name-only match is insufficient. |
| `ms-entra-success` | Successful sign-in for the registered **object ID** | Reconcile event time with account disablement, role and session history. Preserve the provider event and alert IDs before response. |

Open Investigations and the finding's case and observation. Reconcile normalized action/outcome, provider event identity, registered revision, provenance, timestamp and available principal. A shared or missing IP cannot establish a person's identity. For the approved controlled interaction, record its event UUID and verify the active placement:

```sh
deceptionfield --config manager.toml microsoft verify sandbox-document --event-id "$EVENT_UUID"
```

This records local commissioning against an existing detected observation. The originating authorized exercise, recipient alert and exact visibility still require separate evidence. Run commissioning in a dedicated sandbox site and receiver space where synthetic alerts cannot reach operational response automation.

**Wazuh.** Install the [base 4.14.10 pack](../deployment/integrations/wazuh-2.0.2/README.md). Check IDs 100814–100817 for conflicts, install [microsoft_rules.xml](../deployment/integrations/microsoft/microsoft_rules.xml) in the same rules directory, validate with `wazuh-analysisd -t`, then use the approved manager reload procedure. Merge the four [reader mappings](../deployment/integrations/microsoft/reader-mapping.toml) into the existing reader table once. Select a destination authorized for this site and enable its SOC context projection. Read back the exact site, sensor, agent, event UUID and rule. Preserve index, document and alert IDs.

**Elastic.** Install the [base pipeline and index template](../deployment/integrations/elastic-2.0.2/README.md). For an existing concrete index, check the current mapping and apply [the keyword addition](../deployment/integrations/microsoft/existing-index-mapping.json) via `PUT /{approved-index}/_mapping`. The updated index template carries the same mapping for future indices. Existing documents written under disabled dynamic mapping need a separately approved reindex to expose their earlier unindexed fields. Install the four [ms-*.json rules](../deployment/integrations/microsoft) in the designated Kibana space with the detection rule API and restrict each rule's index pattern to the receiver's approved sources. Each uses a one-minute schedule, ten-minute lookback and empty action list. Use the base pack's exact alert verifier with the rule UUID from the installed JSON. Preserve its source and native alert IDs.

All four rules require a restricted placement, trusted Microsoft finding rule/ref, expected listener/action/outcome and absence of a confirmed exercise marker. A user-supplied event label cannot authorize suppression. Compare event time, collector receipt time, destination visibility and native alert time individually.

## 5. Retire and reconcile

1. Stop distributing the placement. Record its current immutable binding, provider object ID, any unresolved findings, and applicable holds. Stop new test interactions and freeze other changes to the exact sandbox object.
2. Retire the manager profile and use `drain` repeatedly to pick up delayed pre-retirement events within provider retention. Preserve evidence and audit records under the site's policy.
3. Inspect the target with the dedicated operator identity. Compare provider audit records, the current resource, ETag and original receipt. For Entra independently verify no active or eligible directory roles, Azure grants or pending license/group assignments. Keep the account disabled. Graph user removal has no conditional ETag delete, so exclusive operator control over the sandbox object during removal is required.
4. Remove the approved object through the same private receipt. The helper requires the matching marker and ownership readback, uses conditional deletion for the blob and SharePoint file, and checks absence after deletion. An ownership mismatch or change stops cleanup. A provider soft delete, copy, version, snapshot or legal hold can retain data after the active object disappears; follow the provider's retention policy. [Graph user deletion](https://learn.microsoft.com/en-us/graph/api/user-delete?view=graph-rest-1.0)

```sh
deceptionfield --config manager.toml microsoft retire sandbox-document
deceptionfield --config manager.toml microsoft drain sandbox-document
python "$helper" inspect --config "$cfg" --receipt "$receipt"
python "$helper" remove --config "$cfg" --receipt "$receipt" --approve "$MARKER"
```

Retain the retired receipt and last collection checkpoint. Review whether dedicated collector credentials/rules can be retired after pending deliveries reconcile. Leave other profiles, shared logging, existing cases and independently retained evidence under their owners' policies.

## Reproduce the offline checks

From this source root, use the normal project Python environment. The optional Wazuh command uses the already-cached official 4.14.10 image in a short-lived container with its network disabled.

```sh
python -B -m unittest discover -s deployment/microsoft -v
python -B deployment/integrations/microsoft/test_rules.py
sh deployment/integrations/microsoft/test_wazuh.sh
```

If a SharePoint checkpoint exceeds the provider history window, polling stops. After reviewing the reported gap, run `deceptionfield --config manager.toml microsoft acknowledge-gap PROFILE`. The manager records the unrecoverable interval and operator before advancing. Status reports the cumulative gap count. Entra collection uses a 30-minute event-time overlap. Records published outside that overlap require independent reconciliation.
