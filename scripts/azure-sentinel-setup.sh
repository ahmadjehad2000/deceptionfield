#!/bin/sh
# Create what the `sentinel` destination needs in Azure (docs/notifications.md, Microsoft Sentinel), with the az CLI:
# a data collection endpoint, the custom table DeceptionfieldEvents_CL, a data collection rule sending its stream
# to the table, and an app registration with "Monitoring Metrics Publisher" on that rule. It prints the
# [destination_profiles.sentinel] table for manager.toml and writes the app's secret to sentinel.secret (mode 0600).
#
#   az login
#   sh scripts/azure-sentinel-setup.sh RESOURCE_GROUP WORKSPACE_NAME [NAME_PREFIX]
#
# The workspace must exist (Sentinel's). Everything is created in the workspace's resource group and region and
# named NAME_PREFIX-* (deceptionfield by default). To remove it all: delete the app registration
# (az ad app delete --id CLIENT_ID), the rule, the endpoint and the table.
set -eu
[ $# -ge 2 ] || { echo "usage: $0 RESOURCE_GROUP WORKSPACE_NAME [NAME_PREFIX]" >&2; exit 2; }
RG=$1; WS=$2; NAME=${3:-deceptionfield}
API=2023-03-11
command -v az >/dev/null || { echo "the az CLI is required" >&2; exit 1; }

SUB=$(az account show --query id -o tsv)
TENANT=$(az account show --query tenantId -o tsv)
WS_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query id -o tsv)
LOCATION=$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query location -o tsv)
echo "Workspace $WS in $LOCATION (subscription $SUB)"

echo "1. Custom table DeceptionfieldEvents_CL"
az rest --method put --url "https://management.azure.com$WS_ID/tables/DeceptionfieldEvents_CL?api-version=2022-10-01" \
  --body '{"properties":{"schema":{"name":"DeceptionfieldEvents_CL","columns":[
    {"name":"TimeGenerated","type":"datetime"},{"name":"Kind","type":"string"},{"name":"EventId","type":"string"},
    {"name":"Event","type":"string"},{"name":"Severity","type":"string"},{"name":"Source","type":"string"},
    {"name":"Incident","type":"string"},{"name":"Reference","type":"string"},{"name":"Title","type":"string"},
    {"name":"Summary","type":"string"},{"name":"Url","type":"string"},{"name":"Ocsf","type":"dynamic"}]}}}' >/dev/null

echo "2. Data collection endpoint $NAME-dce"
DCE_ID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Insights/dataCollectionEndpoints/$NAME-dce"
az rest --method put --url "https://management.azure.com$DCE_ID?api-version=$API" \
  --body "{\"location\":\"$LOCATION\",\"properties\":{\"networkAcls\":{\"publicNetworkAccess\":\"Enabled\"}}}" >/dev/null
DCE_URL=$(az rest --method get --url "https://management.azure.com$DCE_ID?api-version=$API" \
  --query properties.logsIngestion.endpoint -o tsv)

echo "3. Data collection rule $NAME-dcr"
DCR_ID="/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Insights/dataCollectionRules/$NAME-dcr"
COLUMNS='[{"name":"TimeGenerated","type":"datetime"},{"name":"Kind","type":"string"},{"name":"EventId","type":"string"},
  {"name":"Event","type":"string"},{"name":"Severity","type":"string"},{"name":"Source","type":"string"},
  {"name":"Incident","type":"string"},{"name":"Reference","type":"string"},{"name":"Title","type":"string"},
  {"name":"Summary","type":"string"},{"name":"Url","type":"string"},{"name":"Ocsf","type":"dynamic"}]'
az rest --method put --url "https://management.azure.com$DCR_ID?api-version=$API" --body "{
  \"location\":\"$LOCATION\",
  \"properties\":{
    \"dataCollectionEndpointId\":\"$DCE_ID\",
    \"streamDeclarations\":{\"Custom-DeceptionfieldEvents\":{\"columns\":$COLUMNS}},
    \"destinations\":{\"logAnalytics\":[{\"workspaceResourceId\":\"$WS_ID\",\"name\":\"workspace\"}]},
    \"dataFlows\":[{\"streams\":[\"Custom-DeceptionfieldEvents\"],\"destinations\":[\"workspace\"],
                   \"transformKql\":\"source\",\"outputStream\":\"Custom-DeceptionfieldEvents_CL\"}]}}" >/dev/null
DCR_IMMUTABLE=$(az rest --method get --url "https://management.azure.com$DCR_ID?api-version=$API" \
  --query properties.immutableId -o tsv)

echo "4. App registration $NAME-sentinel, Monitoring Metrics Publisher on the rule"
umask 077
CLIENT_ID=$(az ad sp create-for-rbac --name "$NAME-sentinel" --role "Monitoring Metrics Publisher" --scopes "$DCR_ID" \
  --query appId -o tsv --only-show-errors 2>/dev/null || true)
[ -n "$CLIENT_ID" ] || { echo "could not create the app registration (needs Application Administrator or similar)" >&2; exit 1; }
az ad app credential reset --id "$CLIENT_ID" --display-name deceptionfield --years 1 --query password -o tsv \
  --only-show-errors > sentinel.secret
echo "   secret written to ./sentinel.secret: move it next to manager.toml as secrets/sentinel.secret"

cat <<TOML

# Role assignments can take a few minutes to apply: a test send may read "HTTP 403" until then.
[destination_profiles.sentinel]
type = "sentinel"
tenant_id = "$TENANT"
client_id = "$CLIENT_ID"
client_secret_file = "secrets/sentinel.secret"
dce_url = "$DCE_URL"
dcr_id = "$DCR_IMMUTABLE"
TOML
