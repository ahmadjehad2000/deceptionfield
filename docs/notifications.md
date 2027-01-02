# Notifications and integrations

When an incident opens or changes, the manager queues a **notice** for each destination the incident routes to, and the worker sends it: a signed webhook, a chat message, an email, a page, a SIEM event or a PSA ticket. Observation **records** keep going to site destinations as before, now also to syslog and Splunk, and every record and notice carries an OCSF Detection Finding.

Nothing is sent by the request that raised or moved the incident. The notice is stored in the same transaction as the incident change, and `deceptionfield worker` sends it.

## Destinations and scopes

| Scope | Carries | Edited in | Types |
|---|---|---|---|
| Install-wide `[destinations]` in `manager.toml` | records, every client | the config file | `elastic`, `ndjson`, `splunk_hec`, `syslog` |
| Site | records of that site | the console (Operations, Site destinations) | `elastic`, `ndjson`, `splunk_hec`, `syslog` |
| Organization (`org`) | notices of every client | the console, the [API](api.md#destinations-routing-and-the-delivery-log) | every notice type below |
| Client | notices of that client | the console, the API | every notice type below |

A site, organization or client destination is built from two parts:

- A **profile**, set by an MSSP admin in **Settings, Destinations** or by whoever administers the host in `manager.toml` under `[destination_profiles.NAME]`. It holds the endpoint and the secrets (in the file, the paths of the secret files). See [Configuration](configuration.md#destination-profiles).
- **Options**, edited in the console or the API: the filter and the fields listed under [Options](#options). Options can never set an endpoint, a secret or a file path; a save that tries is refused.

Notice destination names are one namespace across the organization scope and every client scope.

## Channels and profile fields

Every profile has `type`, and may set `allow_private` and `allow_http` (both `false` by default, see [Outbound rules](#outbound-rules)). Paths are relative to the directory of `manager.toml`.

| `type` | Profile fields | What is sent |
|---|---|---|
| `webhook` | `url`, `secret_file`, optional `ca_file` | The notice as JSON, signed. See [Webhook](#webhook) |
| `slack` | `url_file` (the incoming-webhook URL) | One message per notice: a headline, the incident's facts and a link |
| `teams` | `url_file` (the URL of a Workflows webhook) | One Adaptive Card 1.4 per notice. See [Microsoft Teams](#microsoft-teams) |
| `email` | `host`, `port`, `user`, `password_file`, `sender`, optional `ca_file` | One plain-text message per notice, subject `[DF-INC-<uid>] <severity> <event>`, with the notice as JSON at the end. STARTTLS is required: without it nothing is sent and the notice is rejected |
| `pagerduty` | `url` (the Events API v2 enqueue URL), `routing_key_file` | One alert per incident, keyed `df-<uid>`: `opened`, `raised` and `reopened` trigger it, `acknowledged` acknowledges it, `resolved` resolves it |
| `opsgenie` | `url` (the API base, such as `https://api.opsgenie.com`), `key_file` | One alert per incident with alias `df-<uid>`: created, acknowledged and closed the same way |
| `syslog` | `host`, `port`, `transport` (`tcp`, `tls` or `udp`), optional `framing` (`octet-counting`, the default, or `newline`), optional `ca_file` | One CEF line per notice or record in an RFC 5424 message (facility local0): one datagram each over UDP, and over TCP and TLS framed as `framing` says. See [Syslog framing](#syslog-framing) |
| `splunk_hec` | `url` (the collector's event URL), `token_file`, optional `ca_file` | One HEC request per batch; each event's `event` is the notice or record, `host` the manager's hostname and `fields.df_id` its id, the same on every retry. See [Splunk](#splunk) |
| `connectwise` | `url` (the API base, ending `/apis/3.0`), `company_id`, `public_key`, `client_id`, `private_key_file` | One ticket per incident. See [PSA tickets](#psa-tickets) |
| `autotask` | `url` (the REST base, ending `/V1.0`), `username`, `integration_code`, `secret_file` | One ticket per incident |
| `halopsa` | `url` (the instance base), `auth_url` (the token endpoint), `client_id`, `client_secret_file` | One ticket per incident; a client-credentials token is fetched for each exchange |
| `sentinel` | `tenant_id`, `client_id`, `client_secret_file`, `dce_url`, `dcr_id`, optional `stream` (default `Custom-DeceptionfieldEvents`), optional `login_url` | Notices and records as rows of a Log Analytics custom table, through the Logs Ingestion API. See [Microsoft Sentinel](#microsoft-sentinel) |
| `elastic` | `url`, `index`, optional `key_file`, optional `ca_file` | Records only, through the bulk API |
| `ndjson` | `path` | Records only, appended to a local file |

### Private certificate authorities

An HTTPS or TLS destination's certificate is checked against the public authorities. A self-hosted Splunk, Elasticsearch, webhook receiver, syslog receiver or mail server usually has a certificate from an authority of your own: name that authority's certificate (PEM) in the profile's `ca_file`. The `splunk_hec`, `elastic`, `webhook`, `syslog` and `email` profiles take it. With a `ca_file`, the destination's certificate must chain to that file and to no other authority, and its name must still match the host in the profile. There is no setting that turns the check off.

```toml
[destination_profiles.soc-splunk]
type = "splunk_hec"
url = "https://splunk.example.internal:8088/services/collector/event"
token_file = "splunk.token"
ca_file = "example-ca.pem"
allow_private = true
```

A certificate that fails the check (the wrong `ca_file`, a self-signed certificate with none, a name the certificate does not carry) holds the delivery as `delayed` with the reason `Destination certificate not trusted`, and nothing is sent: no event, no token and no password. The file is read at every send: put the right authority's certificate in it and the delivery goes out on its next retry.

### Syslog framing

Over UDP each message is one datagram. Over TCP and TLS a receiver has to know where one message ends, and there are two conventions:

- `framing = "octet-counting"` (the default): each message is preceded by its length, as RFC 5425 and RFC 6587 describe. syslog-ng and rsyslog read it.
- `framing = "newline"`: each message ends with a line feed. Use it for a receiver that reads the stream line by line: a **Splunk TCP input** and a **Wazuh** manager's `syslog` remote input. With octet counting these two merge or split notices while the delivery still reads `written`, because syslog over TCP has no answer.

```toml
[destination_profiles.wazuh]
type = "syslog"
host = "wazuh.example.internal"
port = 514
transport = "tcp"
framing = "newline"
allow_private = true
```

A CEF line never holds a line break (they are escaped), so newline framing loses nothing.

### Splunk

Give the destination's HEC token a list of allowed indexes in Splunk, and set the destination's `index` option to one of them. Splunk answers an event for an index that does not exist with HTTP 200 and drops it when the token may write to any index; with a token restricted to named indexes it answers with an error, and the delivery reads `rejected` with `HEC code 7` where you can see it.

### Microsoft Teams

Create the webhook with the Workflows app in Teams ("Post to a channel when a webhook request is received") and put its URL in the file `url_file` names. Office 365 connector URLs are not the target: Microsoft has retired them. Teams answers 202 when the flow run is queued, which the delivery log shows as `acknowledged`; a flow that fails afterwards shows in its own run history in Teams.

**SMS** has no channel: point a `webhook` destination at an SMS gateway or an automation that sends the text.

### Options

All notice types take `filter`:

- `min_severity`: `low` (the default), `medium`, `high` or `critical`. The incident's severity when the event happened must be at least this.
- `events`: which of `opened`, `raised`, `reopened`, `acknowledged`, `resolved` to send. Left out, PagerDuty, Opsgenie and the three PSA types take all five, so the alert or ticket follows the incident; the others take `opened`, `raised` and `reopened`.
- `clients` (organization scope): client slugs. Empty means every client.

Type fields:

| `type` | Options |
|---|---|
| `email` | `to`: 1 to 10 addresses |
| `splunk_hec` | `sourcetype` (default `deceptionfield:ocsf`), optional `index` |
| `connectwise` | `board_id`, `company` (the company identifier), `close_status` and `reopen_status` (status names), `close_on_resolve` (default `true`) |
| `autotask` | `queue_id`, `company_id`, `priority`, `close_status`, `reopen_status` (status ids), `close_on_resolve` |
| `halopsa` | `tickettype_id`, `client_id` (the Halo customer), `close_status`, `reopen_status` (status ids), `close_on_resolve` |

## Secrets

A secret is always named by a `*_file` field of the profile: the webhook signing secret, a Slack or Teams URL, an SMTP password, a routing or API key, a PSA key or client secret. In `manager.toml` the field names a file, which the worker reads each time it sends; in **Settings, Destinations** it takes the secret itself, stored encrypted under the manager's secret. The secret is never stored in the database in the clear, returned by the API, shown in the console, written to the audit log or logged; the worker drops the HTTP client's request lines from its log because a Slack or Teams URL is itself a secret. Give the files the same owner and mode as `manager.toml`.

The API and the console show a destination's profile by name only. A delivery's `reason` and a test's result come from a fixed list of sentences (`HTTP 503`, `Bulk HTTP 401`, `Destination unavailable`, `Destination certificate not trusted`, `Destination address refused`, `Ticket busy`, `Test delivered` and so on), never from what the remote end said.

## Outbound rules

Before every send the worker resolves the destination's host and checks each address:

- Always refused: link-local addresses (including the cloud metadata address `169.254.169.254`), `fd00:ec2::254`, `100.100.100.200`, unspecified, multicast and reserved addresses, and anything else that is not globally routable.
- Loopback, RFC 1918, CGNAT and IPv6 unique-local addresses are refused unless the profile sets `allow_private = true`.
- `http://` URLs are refused unless the profile sets `allow_http = true`.

A refused send is `rejected` with `Destination address refused`. HTTP requests ignore proxy environment variables, follow no redirects (a 3xx answer is a rejection) and time out after 10 seconds. `elastic` and `ndjson` destinations are not checked. The name is resolved once for the check and again by the request, so a name that changes its answer between the two is not caught; profiles come only from the host's administrator.

## Routing

For an incident event, the candidates are the enabled destinations at organization scope and at the incident's client's scope. Then, in order:

1. **The client's routing mode for the destination's type** (the client page, or `PUT /api/v1/clients/{slug}/routing`): `inherit` (the default) keeps organization and client destinations, `override` keeps only the client's own, `off` keeps none.
2. **The destination's filter**: severity at least `min_severity`, the event among `events`, and at organization scope `clients` empty or naming the client.

One notice is queued per remaining destination. A destination added later gets only what happens from then on. What waits follows its destination: **switched off**, it is not sent, within seconds, and stands among its deliveries as `rejected` with that reason, to be sent again by hand once it is on; **edited**, it goes to the destination as it is now, so a corrected address also gets what the wrong one could not take.

## Delivery, order and retries

- The events are `opened`, `raised` (a new finding raised the severity), `reopened`, `acknowledged` and `resolved`. Each is queued once per destination; a repeat of the same event in the same reopen cycle (or at the same severity, for `raised`) queues nothing.
- **Several incidents resolved at once** (the incident list, or `POST /api/v1/incidents/resolve`) send what each needs and no more. PagerDuty, Opsgenie and the PSA types keep one alert or ticket per incident, so each of these is closed by its own `resolved` notice, as are the records of a webhook, syslog, Splunk or Sentinel destination that asks for `resolved`. Slack, Teams and email are read by people: where their `events` name `resolved`, one message goes out per call (50 incidents), about the most severe, and says how many others were resolved with it. Without `resolved` among their events, the default, they get nothing, as from a single resolve.
- **Order.** An incident's notices to one destination are sent in the order they were queued. A later notice waits while an earlier one is still queued or delayed, so a resolve never overtakes a delayed trigger. A rejected notice does not hold the others back.
- **Outcomes.** A 2xx answer is `acknowledged` (`written` for syslog and NDJSON, which have no answer). 408, 429, 5xx and connection failures are `delayed` and retried with a growing, randomised wait of up to 5 minutes, without a limit on attempts. A connection failure reads `Destination unavailable`, or `Destination certificate not trusted` when the destination's certificate failed its check. Other answers are `rejected`. An Elasticsearch cluster that refuses a whole bulk request (400, 401, 403, 404, 405 or 413: a wrong or missing key, no right to the index) rejects every record in it with `Bulk HTTP <status>`; a record the cluster refuses on its own reads `Bulk HTTP <status>` followed by the kind of refusal. An Autotask answer of 500 with an `errors` list is a refusal of the request and is `rejected` as well.
- **Replay.** A rejected delivery is queued again from the destination's delivery log in the console, or with `POST /api/v1/deliveries/{id}/replay`.
- The worker takes up to 100 deliveries per destination per pass and spends at most 30 seconds sending them; the rest wait for the next pass.

Receivers should treat delivery as at-least-once. A webhook receiver deduplicates on `X-DF-Delivery`, Splunk on `fields.df_id`; PagerDuty and Opsgenie deduplicate on the alert key.

## The notice

```json
{
  "schema": "deceptionfield.notice/1",
  "id": "soc-hook-812",
  "event": "opened",
  "sequence": 0,
  "incident": {"uid": "6f1c…", "ref": "INC-42", "client": "example", "site": "example-hq",
               "source_kind": "peer", "source": "203.0.113.50", "source_user": "",
               "url": "https://df.example.com/app/incidents/42"},
  "driver": {"verdict": "none", "text": ""},
  "snapshot": {"state": "open", "severity": "high", "resolution": "", "reopened": 0,
               "opened": "…", "last_seen": "…", "acknowledged_at": null, "resolved_at": null},
  "ocsf": { }
}
```

`id` is the destination's name and the delivery's number, the same on every retry. `snapshot` is the incident as it was when the event happened. `incident.url` is absolute only when the public address (`public_url`, Settings, Reachability) is set; without it the URL is a path, and chat, email and paging messages leave the link out. A test send has `"test": true`, incident `INC-0` and source `192.0.2.1`.

### OCSF Detection Finding

`ocsf` is an OCSF 1.3.0 Detection Finding (class 2004):

| Field | Value |
|---|---|
| `class_uid`, `category_uid` | 2004, 2 |
| `activity_id`, `type_uid` | 1 create (`opened`), 2 update (`raised`, `reopened`, `acknowledged`), 3 close (`resolved`); `type_uid` is `200400 + activity_id` |
| `severity_id` | low 2, medium 3, high 4, critical 5 |
| `status_id` | open 1, acknowledged 2, resolved 4 |
| `time` | The event's time, epoch milliseconds |
| `metadata` | `version` `1.3.0`, `product` `{name, vendor_name, version}` |
| `finding_info` | `uid` (the incident's uid), `title` (its rules' titles, most severe first), `attacks` |
| `attacks` | One `{technique: {uid}, version}` per MITRE ATT&CK technique of the incident's rules; also under `finding_info.attacks` |
| `evidences[0].src_endpoint.ip` | The source of a network incident |
| `evidences[0].actor.user.name` | The user name the source tried to sign in to a decoy with, when it tried one (in a notice: the latest among the incident's last 20 findings) |
| `evidences[0].data.llm_model` | Notices only: the model the source asked a honey LLM key's endpoint for, when it named one |
| `device.uid`, `actor.user.name` | The host and local user of a file incident; `actor` is left out when no user is known |

The user name and the model are the only things a source sent that a notice carries, and only inside `ocsf`: both are printable text chosen by the source, cut when stored. No chat message, email, page or ticket text includes them, and no notice carries a path, a header, an excerpt, a tool argument or anything of a password.

In a notice, state and severity are the snapshot's and the rules are those of the incident when the notice is sent. Every notice and record of one incident has the same `finding_info.uid`, so a SIEM can fold them into one finding.

### What a record says

A record (NDJSON, Elasticsearch, syslog, Splunk, Sentinel) carries these beside the observation's own fields, each only when there is something to say:

| Key | What it says |
|---|---|
| `finding` | `rule`, `severity`, `title`, `incident` (`INC-7`) and `alert`: `opened` for the first finding of an incident, `raised` for one that makes it worse, `repeat` for the rest. Alert on the first two. `null` when the observation raised no finding |
| `actor` | Who touched a decoy file: `user`, `process` (the program) and `pid`, as the host reported them. On Linux, people of LDAP, Active Directory or Google OS Login are named too, through the host's own `getent` |
| `repeats` | Instead of `actor`: how many more times the file was opened in the last minutes, as one record |
| `planted` | A planted password was used: `sensor` is the host it was stolen from, `item`, `title` and `file` the breadcrumb |
| `decoy` | A decoy file was touched: its `title`, its name (`file`) and where it was put (`location`: `documents`, `shared` or `profile`). An edit of a profile has no `file` |
| `token` | The `label` and `kind` of the canary token or honey account |
| `ocsf` | The OCSF Detection Finding, below. `actor` is in it too, as `actor.user` and `actor.process` |

The finding's title says the same in one line: *Planted credential used on a decoy (stolen from web-02)*, *Cloud key used (Backup export account)*. The names are ones this install gave (a sensor, a token's label), never text a source sent. In CEF they are `suser`, `sproc` and `spid`, `cs2` (`stolenFrom`), `cs3` (`token`) and `cs4` (`placement`).

A record whose `schema` is `deceptionfield.health/1` is about the deception itself: a sensor, decoy, capture or destination that failed or recovered ([Health records](monitoring.md#health-records)).

[Wazuh](wazuh.md) has ready rules for all of these.

**OCSF.** Every observation record has a key `ocsf`: the Detection Finding of the observation's finding and its incident, or `null` when the observation raised no finding. Its activity is create for the finding that opened the incident and update for later ones; its severity and status are the incident's when the record is sent; its source is the observation's own peer or sensor. A record of a network observation whose sensor sent one also has `detail`: what the decoy kept of the request or connection, with the fields and limits given under [Finding evidence](api.md#finding-evidence), and never a password. The other keys of a record are unchanged.

## Webhook

Each request is a `POST` of the notice as JSON with three headers:

- `X-DF-Timestamp`: Unix seconds when it was signed.
- `X-DF-Signature`: `v1=` and the hex HMAC-SHA256, keyed with the shared secret, of the timestamp, a dot and the raw body.
- `X-DF-Delivery`: the notice's `id`.

Verify the signature over the bytes as received, before parsing them, and refuse a timestamp more than 5 minutes from your clock:

```python
import hashlib
import hmac
import time


def verified(secret: bytes, headers, body: bytes) -> bool:
    try:
        stamp = int(headers["X-DF-Timestamp"])
    except (KeyError, ValueError):
        return False
    if abs(time.time() - stamp) > 300:
        return False
    expected = "v1=" + hmac.new(secret, str(stamp).encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers.get("X-DF-Signature", ""))
```

Answer 2xx once the notice is stored. Keep the `X-DF-Delivery` values you have handled and ignore a repeat.

## PSA tickets

An incident has one ticket at each PSA destination.

- **Marker.** The ticket's summary (ConnectWise, at most 100 characters; HaloPSA) or title (Autotask) starts with `[DF-INC-<uid>]`, where `<uid>` is the incident's UUID, followed by the incident's title. The uid is unique across installs, so two installs sharing a PSA never touch each other's tickets. Do not remove the marker from a ticket.
- **What each notice does.** The first notice to arrive creates the ticket, with the notice as its description. After that `raised` and `acknowledged` add a note; `reopened` adds a note and, if the ticket was closed by a resolve, sets `reopen_status`; `resolved` adds a note and sets `close_status` unless `close_on_resolve` is `false`.
- **One ticket, also after a crash.** The manager records that it is about to create the ticket before it calls the PSA. Until the ticket's id is stored, every attempt first searches the PSA for the marker and adopts the ticket it finds (the lowest id whose summary starts with the whole marker) instead of creating another. A worker that died after the PSA created the ticket, or an answer lost on the way, therefore ends with the same one ticket. Two workers never work on one ticket at once: the second is delayed with `Ticket busy`.
- **A note may repeat.** If the worker stops after a note was added but before the delivery was marked done, the retry adds the note again. Creating, closing and reopening do not repeat.
- **Failures.** A 4xx answer to the search or the create rejects the notice and marks the ticket failed; fix the profile or options and replay the delivery. A 408, 429, 5xx or connection failure is retried.
- The sync is one way. Closing or commenting on the ticket in the PSA changes nothing in deceptionfield.

### Microsoft Sentinel

The `sentinel` type writes to a Log Analytics workspace (the one Sentinel runs on) through the Azure Monitor Logs Ingestion API. In Azure:

1. Create a **data collection endpoint** (DCE) in the workspace's region. Its *Logs ingestion* URL is `dce_url`.
2. Create a **custom table** `DeceptionfieldEvents_CL` with the columns `TimeGenerated` (datetime), `Kind`, `EventId`, `Event`, `Severity`, `Source`, `Incident`, `Reference`, `Title`, `Summary`, `Url` (string) and `Ocsf` (dynamic).
3. Create a **data collection rule** (DCR) on that endpoint with a stream `Custom-DeceptionfieldEvents` of the same columns, sent to the table (the transformation `source` is enough). Its *immutable id* (`dcr-` and 32 hex digits) is `dcr_id`.
4. Register an **app** in Entra ID, make a client secret (put it in the file `client_secret_file` names), and give the app the role **Monitoring Metrics Publisher** on the DCR. Its directory (tenant) id and application (client) id are `tenant_id` and `client_id`.

```toml
[destination_profiles.sentinel]
type = "sentinel"
tenant_id = "11111111-2222-3333-4444-555555555555"
client_id = "66666666-7777-8888-9999-aaaaaaaaaaaa"
client_secret_file = "secrets/sentinel.secret"
dce_url = "https://deceptionfield-abcd.westeurope-1.ingest.monitor.azure.com"
dcr_id = "dcr-0123456789abcdef0123456789abcdef"
# stream = "Custom-DeceptionfieldEvents"
# login_url = "https://login.microsoftonline.us"   # a national cloud
```

Each row is one notice (`Kind` `notice`: `Event` is `opened`, `raised` and so on, `Incident` its uid, `Reference` `INC-n`) or one record (`Kind` `record`: `Event` is the action and outcome). `Ocsf` holds the OCSF object the other SIEM types send, so analytics rules can read any field of it. The token is kept until a minute before it expires and dropped on a 401; calls are split under the API's 1 MB. The delivery log shows Azure's answer: `Sign-in refused` (tenant, client id or secret), `HTTP 403` (the app lacks the role on the DCR), `HTTP 404` (a wrong DCR id or stream). Console options cannot change the endpoint, the DCR, the stream or the tenant: they come only from the profile. Tested against a fake of both Azure endpoints, not yet against Azure itself.

`scripts/azure-sentinel-setup.sh RESOURCE_GROUP WORKSPACE` creates the endpoint, the table, the rule and the app with the az CLI and prints the profile above, filled in. Then send a test from the console and look for it in the table.

A KQL query to start an analytics rule from:

```kusto
DeceptionfieldEvents_CL
| where Kind == "notice" and Event in ("opened", "raised", "reopened")
| project TimeGenerated, Severity, Title, Source, Reference, Url
```

## Test sends

**Send test** in the console (or `POST /api/v1/destinations/{id}/probe`) asks the worker to try the destination and shows a fixed sentence as the result.

- Webhook, Slack, Teams, email, syslog, Splunk and Sentinel receive one test notice (`"test": true`).
- **PagerDuty and Opsgenie receive a real alert**, which is resolved or closed straight after. It can page whoever is on call.
- A PSA gets one authenticated read; no ticket is created.

## Not included yet

SMS as its own channel, TAXII for notices (the `intel-worker` export is unchanged), and reading ticket changes back from a PSA.

## The audit log in your SIEM

Every service also writes each audit entry to its own log, as one JSON line: `{"audit": "setting.change", "at": ..., "id": ..., "actor": ..., "client": ..., "target": ..., "detail": ...}`. Whoever takes the manager over can change its database, but not what has left the host. Send the container logs of `manager`, `public` and `worker` to your SIEM with whatever ships logs from that host, or let Docker do it, for example in a `compose.override.yaml` beside `compose.yaml`:

```yaml
services:
  manager:
    logging: {driver: syslog, options: {syslog-address: "tcp+tls://siem.example.com:6514", tag: deceptionfield-manager}}
```

`docker compose logs manager | grep '"audit"'` shows what is there. Worth an alert: `approval.ask`, `agents.update-everyone`, `setting.change` of `agent_download_base`, `finding.reveal-password`, `user.activate`, and any change outside working hours. `DF_AUDIT_LOG=0` turns the lines off.
