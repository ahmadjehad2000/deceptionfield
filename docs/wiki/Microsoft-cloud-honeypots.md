# Microsoft 365 and Azure honeypots

**Available in the development source on main.** The signed 2.0.2-rc.1 download predates these Microsoft collectors. The baseline has been exercised locally with isolated PostgreSQL, provider fixtures and Wazuh’s rule engine. Live Microsoft collection and Microsoft-triggered SIEM alerts require separate sandbox commissioning.

| Registered object | Finding | Evidence to review |
|---|---|---|
| SharePoint document | Restricted document downloaded | Tenant, site/item match, audit ID and Microsoft operation. Preview and access are distinct observations. |
| Private Azure blob | Successful full or range read | Exact storage account, object and status. A properties request or denied read does not trigger the read finding. |
| Disabled Entra account | Sign-in attempt or unexpected success | Directory object match and provider status code. A typed username alone is insufficient to open a finding. |

## Follow one document

1. Use the source checkout and migrate an isolated manager database. Designate a Microsoft sandbox and a private SharePoint library. The operator guide lists permissions and how to generate a receipt for one synthetic workbook.
2. Bind that receipt to one Deceptionfield site. Register the profile and schedule repeated bounded polls using a separate read-only collector identity.
3. Download the workbook once with an authorized test reader. In **Integrations**, check the query status and latest interaction. In **Investigations**, open the resulting finding and follow its observation link to the provider record.
4. Use the manager's verification command with the exact qualifying observation UUID. Record the downstream Wazuh or Elastic alert ID separately. Microsoft publication delay can dominate the time from download to alert.
5. Retire the placement, collect outstanding pre-retirement records, and verify ownership before removing the synthetic object. Preserve the provider and manager evidence.

[Operator guide, configuration examples and cleanup commands](https://github.com/ahmadjehad2000/deceptionfield/blob/main/docs/MICROSOFT.md) · [Sandbox provisioning helpers](https://github.com/ahmadjehad2000/deceptionfield/tree/main/deployment/microsoft) · [Microsoft SIEM rules](https://github.com/ahmadjehad2000/deceptionfield/tree/main/deployment/integrations/microsoft)
