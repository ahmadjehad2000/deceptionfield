# Verification

What each integration has been run against, and what that run showed. Every row names the software or the
document, its version, what was exercised and the date. Nothing is listed that was not run.

There are three levels.

- **Verified against the vendor's software.** The vendor's own product ran in a container and Deceptionfield
  delivered to it over the network; the result was then read back out of the product (a search, a query, a
  mailbox, an audit log). No account is involved, so anyone can repeat it: `tests/live/README.md`.
- **Verified against the vendor's published contract.** The requests Deceptionfield sends, or the records it
  reads, were held against the vendor's public API reference, OpenAPI description or documented example
  records. This level is for services that exist only as someone's account.
- **Live test available (needs an account).** A test in `tests/live/` runs the integration against a real
  account as soon as its environment variables are set. It makes one artefact marked as a test and removes it
  where the API can. `tests/live/README.md` lists the account and the least privilege each needs.

All runs below were made on 2026-12-19 from a Windows 11 host with Docker Desktop, against a PostgreSQL 16 test
database.

## Verified against the vendor's software

Run with `uv run python tests/live/stack.py up`, then `DF_LIVE_STACK=1 uv run pytest -q tests/live -k stack`:
33 tests, 32 passed, 1 skipped (the wrong-key test on OpenSearch, whose security plugin is off in the stack).

| Integration | Verified against | What was exercised | Result |
|---|---|---|---|
| Splunk HEC (`splunk_hec`) | Splunk Enterprise 10.6.2.5, build b07ce3b48d58, trial licence; image `splunk/splunk@sha256:e26840dfe69ec9ff305c10681664900168849c3ff346a9cf49322b5351841f3f` | Incident notices and observation records to the HTTP Event Collector over TLS, trusted through the profile's `ca_file`; then Splunk's search REST API. Checked on the indexed events: sourcetype `deceptionfield:ocsf`, index, `_time` equal to the event's own time, `host` equal to the manager's hostname, the indexed field `df_id`, and Splunk's automatic JSON extraction of the OCSF finding (`class_uid` 2004, `severity_id`, `finding_info.uid`). A retried delivery arrives with the same `df_id`. A wrong token, a token not allowed the index, and a certificate from another authority | Passed (5 tests). Wrong token: `rejected: HTTP 403`. Index not allowed: `rejected: HEC code 7`. Untrusted certificate: `delayed: Destination certificate not trusted`, nothing sent |
| Splunk TCP input (`syslog`) | The same Splunk, a raw TCP input | Two notices with `framing: newline` | Passed: one Splunk event per notice |
| Elasticsearch (`elastic`) | Elasticsearch 9.6.0, `elasticsearch@sha256:48b1ab981c4d6b5589eece05dcb26269fd4957105adcfadfca07a2c54b3f5b68`, and 8.19.26, `elasticsearch@sha256:7c241dfffb830f9603c8734dbc8d93e6e010e28bd75fececdf609736c7daeefe`; security and TLS on | Records through the bulk API with an API key holding only `create_index`, `index`, `read` and `view_index_metadata` on the index pattern; then read back by id. Checked: the document id is `<sensor>-<event>`, `observed` and `ingested` are mapped as dates and answer a range query, the OCSF finding is intact with `time` and `severity_id` as numbers, a record sent twice is one document at version 2, the console's verify and test both answer. A wrong key, an index the key may not write, a certificate from another authority | Passed (2 tests on each version). Wrong key: `rejected: Bulk HTTP 401`. Forbidden index: `rejected: Bulk HTTP 403 · security_exception`. Untrusted certificate: `delayed: Destination certificate not trusted`. Nothing was written in any of the three |
| OpenSearch (`elastic`) | OpenSearch 3.10.1, `opensearchproject/opensearch@sha256:e4376b22e50c281676aba06a35eefcb28c6481d956ac751c71f2a4551eb4a108`, security plugin off | The same bulk request, mapping and read-back, without a key | Passed (1 test). The destination authenticates with an Elasticsearch API key; OpenSearch's own authentication was not exercised |
| Syslog (`syslog`) | syslog-ng 4.13.1, `balabit/syslog-ng@sha256:a7b2145b53c297ece95f3d3cb6f12204b7ac37a3f4c8ac93161cc81d2fed493c` | RFC 5424 with a CEF message over UDP, over TCP with RFC 5425 octet counting, over TLS, and over TCP with newline framing. Checked in what syslog-ng parsed: priority 131 (facility local0, severity error) for a high incident, hostname, app name `deceptionfield`, message id `CEF`, two notices as two messages, a 6.6 KB message with non-ASCII text and CEF escapes intact. A certificate from another authority | Passed (16 tests across syslog-ng and rsyslog). Untrusted certificate: `delayed: Destination certificate not trusted`, nothing received |
| Syslog (`syslog`) | rsyslog 8.2410.0 (Alpine 3.22 package) | The same over UDP, TCP (octet counting and newline framing) and TLS | Passed |
| Syslog (`syslog`) | Wazuh manager 4.14.11, `wazuh/wazuh-manager@sha256:5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2`, its `syslog` remote input over TCP | Two notices with `framing: newline`, read back from the manager's archive | Passed (2 tests): one archived event per notice, the CEF line whole. With octet counting Wazuh's line reader does not separate the frames, so a Wazuh destination is configured with `framing: newline` |
| Email (`email`) | Postfix 3.10.15 with Cyrus SASL (Alpine 3.22 packages), submission with STARTTLS required | A notice through STARTTLS and AUTH, then the message file in the recipient's Maildir. Checked: accepted `with ESMTPSA`, `From`, `To`, `Subject`, a `Date` with a zone, `Message-ID`, `text/plain; charset=utf-8`, a 1,500-character line and non-ASCII names unchanged after transport. A wrong password, a certificate from another authority | Passed (3 tests). Wrong password: `rejected: SMTP authentication failed`. Untrusted certificate: `delayed: Destination certificate not trusted`, no credentials sent |
| Active Directory honey account (`ad_user`) | Samba 4.21.9 as an Active Directory domain controller (Alpine 3.22 package); the intruder is MIT Kerberos 1.21.3 with impacket 0.13.1, in a second container | A honey account with a service principal name, found over LDAP as a Kerberoasting tool finds it. A real service ticket for the SPN, issued with RC4 (encryption type 23, 0x17) and extracted as a crackable `$krb5tgs$23$` hash. A logon with a wrong password. The domain controller's own audit records of both, signed and posted to the token's event address | Passed (1 test). The ticket request is recorded as `ticket-requested` (event 4769) and the failed logon as `signed-in` (4625); a repeated post counts for nothing; one incident opens, from the intruder's address |
| AD kit forwarder script | Windows PowerShell 5.1.26100 and PowerShell 7.7.1, over Microsoft's documented event XML (see the next section) | The forwarder as the installer writes it, run by PowerShell; only the event log and the network are replaced, by the documented events and by a recorder. What it would post is then given to the ingest route with its signature | Passed (22 tests): 4768, 4769, 4771, 4625 and 4776 are forwarded when they name the honey account and not otherwise; 4769 is matched on `ServiceName`; `::ffff:` addresses are kept as IPv4; the time is the same under the `ar-SA`, `th-TH` and `fi-FI` regional settings |

The Samba run proves the path from a real Kerberos ticket request, through a domain controller's log, to an
incident. It does not run the kit's PowerShell on a Windows domain controller: Samba writes its audit records as
JSON, and it labels a failed Kerberos pre-authentication 4625 where Windows writes 4771. The forwarder's reading
of the Windows Security log is covered by the row beneath it. The kit's account-creation script and scheduled
task have not run on a Windows domain controller.

## Verified against the vendor's published contract

Run with the normal test suite (`tests/test_vendor_contracts.py`, `tests/test_provider_examples.py`,
`tests/test_ad_forwarder.py`), and `tests/test_psa_contract.py` with `DF_PSA_SPECS` set. Every document was
read on 2026-12-19.

| Integration | Verified against | What was exercised | Result |
|---|---|---|---|
| Slack (`slack`) | Slack's reference for incoming webhooks, the section block and message formatting: <https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/>, <https://docs.slack.dev/reference/block-kit/blocks/section-block/>, <https://docs.slack.dev/messaging/formatting-message-text/> | The message for an incident with a 7,000-character title: one `section` block of `mrkdwn` at most 3,000 characters, a `text` fallback, only `&`, `<` and `>` escaped, no escape cut in half, the console link kept | Passed |
| Microsoft Teams (`teams`) | Microsoft's reference for webhooks through Workflows and for cards: <https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook>, <https://learn.microsoft.com/en-us/microsoftteams/platform/task-modules-and-cards/cards/cards-reference> | The envelope (`type: message`, one attachment of `application/vnd.microsoft.card.adaptive`, `contentUrl: null`), Adaptive Card 1.4 with `TextBlock`, `FactSet` and `Action.OpenUrl`, and the 28 KB message limit with the longest incident | Passed. The payload is the shape the Workflows webhook trigger takes; Office 365 connectors, retired by Microsoft in 2026, are not the target |
| PagerDuty (`pagerduty`) | Events API v2: <https://docs.pagerduty.com/developer/send-alert-event>, <https://docs.pagerduty.com/developer/events-api-v2-overview> | `routing_key`, `event_action`, `dedup_key` (255), `payload.summary` (1,024), `payload.source`, `payload.severity` from the four allowed values, `links`, the 512 KB limit; one `dedup_key` per incident across trigger, acknowledge and resolve | Passed |
| Opsgenie and Jira Service Management (`opsgenie`) | Opsgenie Alert API: <https://docs.opsgenie.com/docs/alert-api>; Jira Service Management's integration events, which take the same requests at `https://api.atlassian.com/jsm/ops/integration`: <https://developer.atlassian.com/cloud/jira/service-desk-ops/rest/v1/api-group-integration-events/> | `message` (130), `alias` (512), `description` (15,000), `entity` (512), `source` (100), tags, `details` (8,000), `priority`, and acknowledge and close by alias with `identifierType=alias` | Passed |
| Autotask PSA (`autotask`) | Autotask's REST documentation, <https://autotask.net/help/DeveloperHelp/Content/APIs/REST/>, and its Swagger description, version v1 (`/ATServicesRest/swagger/docs/v1`) | Every request of a ticket's life (query, create, note, status change, the console's test read): path and method, query parameters, body fields against the entity's schema. `dueDateTime` and the note's `ticketID` are sent, a refusal Autotask returns as HTTP 500 with an `errors` list is a rejection, and the marker search uses `contains` | Passed |
| HaloPSA (`halopsa`) | HaloPSA's OpenAPI description, version v2, <https://halo.halopsa.com/api/swagger/v2/swagger.json>, and <https://halopsa.com/apidoc/> | The same, with the client-credentials token request; the search uses `search_summary` with `pageinate` and `page_size` | Passed |
| ConnectWise PSA (`connectwise`) | ConnectWise's OpenAPI description, version 2025.1. ConnectWise publishes it to members of its developer network; the copy used is a public mirror of that file | The same: `/service/tickets`, `/service/tickets/{id}`, `/service/tickets/{parentId}/notes`, the `conditions` and `fields` parameters, `summary` within 100 characters, the JSON Patch status change | Passed |
| PSA, all three | The adapters' own rules, with a stand-in that fails on demand | One ticket per incident: the PSA makes the ticket and the answer is lost, then ten redeliveries adopt it by its marker and none makes a second; a 401, 403 or 404 is a rejection, a 408, 429 or 5xx is retried; every notice of an incident lands on the one ticket | Passed (`tests/test_psa.py`) |
| AWS CloudTrail (`aws` connector) | 55 example records from AWS documentation, each listed with its page in `tests/fixtures/providers/SOURCES.md`, and the LookupEvents reference, <https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html> | Every record wrapped as LookupEvents returns it and read by the connector: each `userIdentity.type` AWS documents (`IAMUser`, `AssumedRole`, `Root`, `AWSService`, `AWSAccount`, `FederatedUser`, `SAMLUser`, `WebIdentityUser`, `IdentityCenterUser`, `Unknown`, and none), calls that failed with an `errorCode`, callers with `AWS Internal` or a service name for an address. AWS's own `AccessDenied` example, with its key as a honey key, raises the finding | Passed (53 records read; 2 are Insights events, which LookupEvents does not return for a key) |
| Entra ID sign-in log (`azure` connector) | Microsoft Graph's sign-in reference and its example responses, v1.0 and beta: <https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0>, <https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta>, <https://learn.microsoft.com/en-us/graph/paging>, <https://learn.microsoft.com/en-us/graph/throttling> | Every published sign-in response read by the connector: a failed sign-in (error 50126), a non-interactive sign-in, an example printed without an id. Paging by `@odata.nextLink` over three pages, and a 429 between them | Passed (7 responses). The record without an id is counted and shown, not passed over. After the 429 the connector reads `failing: Provider unavailable`, keeps its place, and records all three sign-ins once on the next poll |
| Google Cloud audit logs (`gcp` connector) | 16 example entries from Google Cloud documentation (`SOURCES.md`) and the `entries.list` reference, <https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list> | Every entry read by the connector: a service account authenticated by its key, a denied call (status 7), `callerIp` given as `gce-internal-ip`, timestamps with six and nine fractional digits, entries printed as the audit payload alone | Passed (16 entries) |
| Windows Security events | Microsoft's event reference for 4768, 4769, 4771, 4625 and 4776, including the version 2 layout of 4769: <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768> and its sibling pages | Read by the kit's forwarder under PowerShell (the last row of the previous section) | Passed |

### A record that cannot be read is never passed over

A reader that drops what it cannot parse would hide exactly the event a tripwire exists for. Every cloud
connector therefore counts each record it cannot read, and each record that names no active tripwire of its
client. A poll with any such record still records every hit beside it and moves on, and ends
`failing: Provider answer malformed` with the count in the worker's log; the connector's health in the console
and the client's cloud coverage show it until a clean poll.
`test_a_record_that_cannot_be_read_is_counted_and_shown_and_hides_no_other_record` in `tests/test_cloud.py`
proves it with a CloudTrail record whose embedded event is torn.

## The agent, what a decoy keeps, and the upgrade

These are checked by the product's own tests against the real operating system, real sockets and a real
PostgreSQL, not against a vendor.

| Part | Verified on | What was exercised | Result |
|---|---|---|---|
| File-open detection on Windows (`restricted-file-opened`) | Windows 11 build 26100, the agent elevated | A real manager, the agent built for the host, a decoy file placed through the client's plan and read with `type`. The agent arms the audit entry, proves the Security log delivers by reading a decoy itself, and only then reports `watching`; the read's event 4663 becomes a finding that names `cmd.exe` (`tests/test_endpoint_e2e.py`, `TestAuditReportsOpen`) | Passed: the finding is raised within 60 seconds. The same tests are steps of the `trip e2e (windows)` and `agent` jobs of the CI workflow, which runs on every push |
| What a decoy keeps (`detail`) | Windows 11 build 26100; the Go agent's listeners and the Python sensor over real TCP sockets | A posted sign-in form, HTTP Basic authentication, a refused `POST`, an FTP `USER` and `PASS`, hostile bytes (NUL, escape sequences, markup, a right-to-left override), a body and a stream longer than the decoy reads, and a request with every kept field at its limit. Checked in what the manager stored and in every place it is shown: the evidence API, the handoff packet, the observation page, an NDJSON record and a notice | Passed. The user name is kept and the password is in none of them; text is printable ASCII within its limits; the largest request is recorded like any other. The agent's and the sensor's redaction are held to the same vectors (`tests/test_decoy_detail.py`, `agent/internal/listener/capture_test.go`) |
| The two rules on what a client sent | The same | `decoy-credential-tried` for a sign-in, `decoy-service-data` for data sent to a TCP decoy, nothing for a connection that sends nothing, and neither for an address covered by a `scheduled scanner` exception | Passed |
| Upgrade from 0.2.1 | PostgreSQL 16, a database written by the 0.2.1 code (`tests/upgrade/0.2.1.sql`: two clients, a site, sensors, observations with their findings and incidents, audit events, a canary token and its hit) | `migrate` on that database: every table, sequence, index, constraint, trigger and trigger function renamed in one transaction, then the schema compared with a fresh install's; every row counted, foreign keys and uniqueness enforced, sequences continued, the usage triggers and the append-only audit trigger fired against the renamed tables; a second run renames nothing | Passed (`tests/test_adoption.py`) |

## Live test available (needs an account)

Each of these is one command once its variables are set: `uv run pytest -q tests/live -k live -rs`.

| Integration | Test | What it does in the account |
|---|---|---|
| Slack | `test_live_notify.py::test_slack_incoming_webhook_takes_the_message` | Posts one test notice |
| Microsoft Teams | `test_live_notify.py::test_teams_workflow_webhook_takes_the_card` | Posts one test card through a Workflows webhook |
| PagerDuty | `test_live_notify.py::test_pagerduty_opens_one_alert_and_resolves_it` | Triggers one alert twice under one key, then resolves it |
| Opsgenie, Jira Service Management | `test_live_notify.py::test_opsgenie_opens_one_alert_and_closes_it` | Creates one alert, reads it back, closes it |
| Splunk Cloud Platform or Enterprise | `test_live_notify.py::test_splunk_hec_takes_the_notice_and_the_search_finds_it` | Sends one test event and searches for it |
| ConnectWise PSA, Autotask PSA, HaloPSA | `test_live_psa.py::test_one_ticket_through_its_whole_life` | One test ticket: created, found by its marker, noted, closed, reopened, closed, deleted where the API can |
| AWS CloudTrail | `test_live_cloud.py::test_aws_cloudtrail` | Reads the trail with the reader's key; with a honey key, uses it once and waits for the hit |
| Entra ID sign-in log | `test_live_cloud.py::test_entra_sign_in_log` | Reads the sign-in log; with a honey user, waits for its sign-in to arrive as a hit |
| Google Cloud audit logs | `test_live_cloud.py::test_gcp_audit_log` | Reads the audit log; with a honey service account, waits for its use to arrive as a hit |

## What the verification changed

Running against the vendors' software and contracts found these, each fixed and held by a test:

| Found against | What was wrong | Now |
|---|---|---|
| Splunk, Elasticsearch | A self-hosted Splunk or Elasticsearch with a certificate from a private authority could not be reached: the `splunk_hec`, `elastic` and `webhook` profiles had no `ca_file` | They have one, and an untrusted certificate is named as such (`Destination certificate not trusted`) for every destination type |
| Splunk | Events carried no `host`, so Splunk filed them under the collector's own address | `host` is the manager's hostname |
| Splunk TCP input, Wazuh | Syslog over TCP used RFC 5425 octet counting only. A receiver that reads lines merged or lost notices while the delivery read `written` | The syslog profile has `framing: newline` |
| Elasticsearch | A bulk request refused outright (a wrong or under-privileged key) was retried for ever as `delayed` | It is `rejected: Bulk HTTP <status>` |
| Elasticsearch | The console's test read `Connection or access failed` for a working cluster whose index did not exist yet | It reads `Reachable; the first record creates the index` |
| Postfix | The `Date` header ended `-0000` | It carries `+0000` |
| Slack's reference | A long incident title could exceed the 3,000 characters of a section block, which Slack refuses | The headline is cut to fit, never inside an escape |
| Opsgenie's reference | `description` had no cap at the API's 15,000 characters | Capped |
| Autotask's reference | A ticket was created without the required `dueDateTime`, and a note without `ticketID`; Autotask's refusals arrive as HTTP 500 and were retried for ever; the marker search relied on a filter whose handling of brackets is not documented | Both fields are sent, a 500 with an `errors` list is a rejection, and the search uses `contains` on the marker's text |
| HaloPSA's description | The marker search used the general `search` parameter without paging | It uses `search_summary` with paging |
| CloudTrail's published records | A record the reader could not parse failed the poll at that record: the hits in the same answer were not recorded while it stayed in the reading window | Each such record is counted and shown, and every other record is recorded |
| PowerShell under other regional settings | The forwarder wrote the event time in the domain controller's regional calendar and separators, which the manager refuses: a controller set to `ar-SA` or `th-TH` would have posted no usable event | The time is written with the invariant culture |

## What is known about the vendors' behaviour

Facts the runs established that an operator should know:

- **Splunk** answers a HEC event for an index that does not exist with HTTP 200 and drops it, unless the token
  is restricted to named indexes; then it answers code 7 and the delivery reads `rejected`. Give the
  destination's token a list of allowed indexes.
- **Teams** answers a Workflows webhook with 202 when the flow run is queued. That is acceptance, not proof that
  the card was posted: a flow that fails later shows in its run history.
- **Slack, PagerDuty, Opsgenie and Microsoft Graph** send `Retry-After` with a 429. Deliveries and polls retry on
  their own schedule (from one second up to five minutes for a delivery, one minute for a poll), which is slower
  than every documented limit at the volumes a deception platform produces.
- **Entra ID** makes its sign-in log available through Graph only to tenants with Entra ID P1 or P2.
- **Google Cloud** writes a read call by a service account to the Data Access audit log, which is off until it
  is enabled for the service.
