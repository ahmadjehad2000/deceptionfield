# Notifications and integrations

When an incident opens or changes, the manager queues a **notice** for each destination the incident routes to, and the worker sends it: a signed webhook, a chat message, an email, a page, a SIEM event or a PSA ticket. Observation **records** keep going to site destinations as before, now also to syslog and Splunk, and every record and notice carries an OCSF Detection Finding.

Nothing is sent by the request that raised or moved the incident. The notice is stored in the same transaction as the incident change, and `deceptionfield worker` sends it.

## Destinations and scopes

| Scope | Carries | Edited in | Types |
|---|---|---|---|
| Install-wide `[destinations]` in `manager.toml` | records, every client | the config file | `elastic`, `ndjson`, `splunk_hec`, `syslog` |
| Site | records of that site | the manager's Destinations page | `elastic`, `ndjson`, `splunk_hec`, `syslog` |
| Organization (`org`) | notices of every client | the console, the [API](api.md#destinations-routing-and-the-delivery-log) | every notice type below |
| Client | notices of that client | the console, the API | every notice type below |

A site, organization or client destination is built from two parts:

- A **profile** in `manager.toml` under `[destination_profiles.NAME]`, written by whoever administers the host. It holds the endpoint and the paths of the secret files. See [Configuration](configuration.md#destination-profiles).
- **Options**, edited in the console or the API: the filter and the fields listed under [Options](#options). Options can never set an endpoint, a secret or a file path; a save that tries is refused.

Notice destination names are one namespace across the organization scope and every client scope.

## Channels and profile fields

Every profile has `type`, and may set `allow_private` and `allow_http` (both `false` by default, see [Outbound rules](#outbound-rules)). Paths are relative to the directory of `manager.toml`.

| `type` | Profile fields | What is sent |
|---|---|---|
| `webhook` | `url`, `secret_file` | The notice as JSON, signed. See [Webhook](#webhook) |
| `slack` | `url_file` (the incoming-webhook URL) | One message per notice: a headline, the incident's facts and a link |
| `teams` | `url_file` (the workflow or incoming-webhook URL) | One Adaptive Card 1.4 per notice |
| `email` | `host`, `port`, `user`, `password_file`, `sender`, optional `ca_file` | One plain-text message per notice, subject `[DF-INC-<uid>] <severity> <event>`, with the notice as JSON at the end. STARTTLS is required: without it nothing is sent and the notice is rejected |
| `pagerduty` | `url` (the Events API v2 enqueue URL), `routing_key_file` | One alert per incident, keyed `df-<uid>`: `opened`, `raised` and `reopened` trigger it, `acknowledged` acknowledges it, `resolved` resolves it |
| `opsgenie` | `url` (the API base, such as `https://api.opsgenie.com`), `key_file` | One alert per incident with alias `df-<uid>`: created, acknowledged and closed the same way |
| `syslog` | `host`, `port`, `transport` (`tcp`, `tls` or `udp`), optional `ca_file` | One CEF line per notice or record in an RFC 5424 message (facility local0); octet-counted (RFC 5425) over TCP and TLS, one datagram each over UDP |
| `splunk_hec` | `url` (the collector's event URL), `token_file` | One HEC request per batch; each event's `event` is the notice or record and `fields.df_id` its id, the same on every retry |
| `connectwise` | `url` (the API base, ending `/apis/3.0`), `company_id`, `public_key`, `client_id`, `private_key_file` | One ticket per incident. See [PSA tickets](#psa-tickets) |
| `autotask` | `url` (the REST base, ending `/V1.0`), `username`, `integration_code`, `secret_file` | One ticket per incident |
| `halopsa` | `url` (the instance base), `auth_url` (the token endpoint), `client_id`, `client_secret_file` | One ticket per incident; a client-credentials token is fetched for each exchange |
| `elastic` | `url`, `index`, optional `key_file` | Records only, through the bulk API |
| `ndjson` | `path` | Records only, appended to a local file |

**Microsoft Sentinel** has no channel yet. **SMS** has none either: point a `webhook` destination at an SMS gateway or an automation that sends the text.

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

A secret is always a file named by a `*_file` field of the profile: the webhook signing secret, a Slack or Teams URL, an SMTP password, a routing or API key, a PSA key or client secret. The worker reads the file each time it sends. The secret is never stored in the database, returned by the API, shown in the console, written to the audit log or logged; the worker drops the HTTP client's request lines from its log because a Slack or Teams URL is itself a secret. Give the files the same owner and mode as `manager.toml`.

The API and the console show a destination's profile by name only. A delivery's `reason` and a test's result come from a fixed list of sentences (`HTTP 503`, `Destination unavailable`, `Destination address refused`, `Ticket busy`, `Test delivered` and so on), never from what the remote end said.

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

One notice is queued per remaining destination. A destination disabled or added later changes only future events.

## Delivery, order and retries

- The events are `opened`, `raised` (a new finding raised the severity), `reopened`, `acknowledged` and `resolved`. Each is queued once per destination; a repeat of the same event in the same reopen cycle (or at the same severity, for `raised`) queues nothing.
- **Order.** An incident's notices to one destination are sent in the order they were queued. A later notice waits while an earlier one is still queued or delayed, so a resolve never overtakes a delayed trigger. A rejected notice does not hold the others back.
- **Outcomes.** A 2xx answer is `acknowledged` (`written` for syslog and NDJSON, which have no answer). 408, 429, 5xx and connection failures are `delayed` and retried with a growing, randomised wait of up to 5 minutes, without a limit on attempts. Other answers are `rejected`.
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
  "snapshot": {"state": "open", "severity": "high", "resolution": "", "reopened": 0,
               "opened": "…", "last_seen": "…", "acknowledged_at": null, "resolved_at": null},
  "ocsf": { }
}
```

`id` is the destination's name and the delivery's number, the same on every retry. `snapshot` is the incident as it was when the event happened. `incident.url` is absolute only when `public_url` is set in `manager.toml`; without it the URL is a path, and chat, email and paging messages leave the link out. A test send has `"test": true`, incident `INC-0` and source `192.0.2.1`.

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
| `device.uid`, `actor.user.name` | The host and local user of a file incident; `actor` is left out when no user is known |

In a notice, state and severity are the snapshot's and the rules are those of the incident when the notice is sent. Every notice and record of one incident has the same `finding_info.uid`, so a SIEM can fold them into one finding.

**Records.** Every observation record (NDJSON, Elasticsearch, syslog, Splunk) has a new key `ocsf`: the Detection Finding of the observation's finding and its incident, or `null` when the observation raised no finding. Its activity is create for the finding that opened the incident and update for later ones; its severity and status are the incident's when the record is sent; its source is the observation's own peer or sensor. The other keys of a record are unchanged.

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

## Test sends

**Send test** in the console (or `POST /api/v1/destinations/{id}/probe`) asks the worker to try the destination and shows a fixed sentence as the result.

- Webhook, Slack, Teams, email, syslog and Splunk receive one test notice (`"test": true`).
- **PagerDuty and Opsgenie receive a real alert**, which is resolved or closed straight after. It can page whoever is on call.
- A PSA gets one authenticated read; no ticket is created.

## Not included yet

Microsoft Sentinel, SMS as its own channel, TAXII for notices (the `intel-worker` export is unchanged), and reading ticket changes back from a PSA.
