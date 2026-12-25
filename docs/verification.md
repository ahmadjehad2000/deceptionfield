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

## The deployment and the decoys, run here (0.2.4rc2)

Run on 2026-12-21 on a Linux host with 4 vCPU and 15 GB, Docker 29.9.3. The stack is the real one: `install.sh` from
this repository, `deploy/compose.yaml`, and the image built from this repository's `Dockerfile`. The console was built on
the host (`npm run build`, the same output); the sandbox's TLS interception broke `npm ci` inside the build. Nothing
here used an account, so anyone can repeat it.

| Check | Run against | What was exercised | Result |
|---|---|---|---|
| Compose install, backup and restore on a new host (VER-003) | `install.sh` (research profile), PostgreSQL 16, the `backup` service; `scripts/verify-restore.sh` | Install, an SSH session to the Cowrie decoy, **Back up now**, the stack and its volumes destroyed, a second install in another folder, then the restore as [Backups](backups.md) says | Passed after two fixes (below): the restore refused while services ran; the incident and the session's commands came back; login answered 200; the bundled sensor reported again and recorded a second session |
| Let's Encrypt through the bundled Caddy (VER-001) | Pebble (Let's Encrypt's test ACME server, `ghcr.io/letsencrypt/pebble@sha256:0c81f05d…`) and its DNS test server (`pebble-challtestsrv@sha256:0152c8cb…`); Caddy 2.10.2 as `deploy/compose.yaml` pins it, with `DF_PUBLIC_HOST=df.test` | `install.sh` with the public profile. Caddy's global options pointed at Pebble (`acme_ca`, `acme_ca_root`), nothing else changed. Pebble validated over port 80 or 443 like Let's Encrypt | Passed after one fix (below). Certificate issued by Pebble's intermediate for `df.test`. Over it, Caddy answered 404 for `/`, `/login/`, `/app/` and `/api/`, and passed `/wire/` and `/c/` to the manager. Without Pebble's root the TLS check failed. A URL token hit through Caddy with a forged `X-Forwarded-For` recorded the address Caddy saw, not the forged one and not Caddy's (OPS-090) |
| Cowrie personas (VER-014) | `cowrie/cowrie:3.1.8` as pinned, `cowrie.env` written by `deploy/cowrie-persona.sh` | `ssh` with a password through the ingress and the sensor's relay | Passed: SSH banner `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2`; `uname -a` printed the persona's host name, kernel and build string; the session reached the manager with its commands and credential |
| Suricata rules over real attack traffic (VER-012) | Suricata 7.0.3; traffic of redis-cli 7.0.15, the docker CLI 29.9.3, curl 8.5.0, psql 16.15, the MySQL client 8.0.46 and adb 1.0.41 attacking the agent's decoys, captured with tcpdump | Each attack on its own connection; each decoy named the attack (`agent/internal/listener/attacktools_test.go`, `DF_ATTACK_TOOLS=1`); `suricata -r` over each capture with the feed's content rules | Passed after one fix (below): each rule fires on its attack and none on another protocol's. The captures are `tests/fixtures/suricata/*.pcap` and `tests/test_suricata_traffic.py` runs them in CI |
| SMB uploads (VER-008) | Samba's `smbclient` 4.19.5 and impacket | `mkdir` and `put` into the decoy share as a domain user, under research capture | Passed: the file arrived whole, named with its folder, with the credential (`TestSambaSmbclientPutsAFile`, `TestImpacketPutsAFile`). A Windows Explorer copy is in the Windows runbook |
| Decoy replies from a real model (VER-009) | Ollama 0.40.25 on the same 4 CPU cores, `qwen2.5:0.5b` and `qwen2.5:1.5b`, through the ai-worker's relay | The wire's reply request for each surface (`shell`, `http`, `pop3`, `ai-api`), the relay, the provider (`test_a_real_self_hosted_model_answers_every_surface_through_the_relay`, `DF_LIVE_OLLAMA_URL`) | The path works and holds the 3-second budget. On CPU only the 0.5B model answers in time (0.9 to 2.3 s, the first call loading the model), and its answers are weak: it echoed the command and the chat, and wrote a one-line mail with a placeholder. The 1.5B model took over 3 s even when loaded, so the decoys answered from their scripts, as designed. Useful replies need a GPU; see [Decoy replies](llm-replies.md) |
| MISP feed (VER-011) | PyMISP 3.0.0, the library MISP's feed generator is built on (`tests/live/misp_feed_check.py`) | Every event of the feed loaded as a `MISPEvent`; `manifest.json` compared with `MISPEvent.manifest`; `hashes.csv` with `attributes_hashes("md5")` | Passed: identical, apart from PyMISP's defaults on tags and its integer `timestamp` where the feeds MISP servers publish carry a string. Ingestion by a running MISP instance is in the Linux runbook |
| Several managers (VER-017) | Two `manager` replicas behind the stack's nginx ingress (`docker compose up --scale manager=2`), PostgreSQL in its own container, `scripts/loadtest.py`, console API reads sampled every second | 60 s of finding-raising ingest from 16 senders, 50 sensors in one site and then over 10 sites (`prepare --sites`), with one and with two managers | Both managers served (about 43% CPU each) and nothing failed. On one 4-core host the second manager added no throughput: about 300 events a second either way, the load generator, both managers and PostgreSQL sharing the cores; and one site takes one batch at a time, because admission holds the site's lock. Console reads waited 3 to 5 s while ingest saturated the host. Capacity across hosts is in the Linux runbook; see [Scale](scale.md) |
| govulncheck in source mode (VER-018) | govulncheck v1.11.0, still the newest | `govulncheck ./...` on the agent | Still fails to type-check Go 1.27's standard library; CI keeps binary mode on the five agent builds |
| Registry breadcrumbs (VER-007) | The Windows CI runner | `TestRealRegistrySessionsArePlacedAndWithdrawnWithoutATrace`: a PuTTY and a WinSCP session placed in the current user's own hive, read back, withdrawn, every key on their paths compared before and after | Runs in CI's `windows-latest` agent job from 0.2.4rc2 |

## The gaps an MSSP reported, before and after (0.2.4)

Run on 2026-12-22 on a Linux host with 4 vCPU. One enrolled agent (Ubuntu 24.04 with systemd in a container, seven addresses on one interface, 28 listeners, decoy files, breadcrumbs) on 0.2.4rc2 and its own manager; the same questions asked of it, the manager upgraded in place, and the questions asked again.

| Check | Run against | What was exercised | Result |
|---|---|---|---|
| Upgrade in place | 0.2.4rc2's manager and agent | Migrations on the database with its data, then only the manager restarted | The agent updated itself five seconds after the manager was back, under its limits as before, on the same plan revision and persona, with every listener up and nothing lost |
| UDP decoys on several addresses | Connected UDP sockets, `nmap -sU` | OPTIONS to four addresses, a REGISTER right after | rc2 answered on one address and dropped the REGISTER; 0.2.4 answers on all, from the address asked |
| MySQL sign-in | The `mysql` clients of 8.0 and 8.4, MariaDB's 10.11 | Sign-in with and without TLS, then queries | Signed in with `caching_sha2_password` or `mysql_native_password`, as the claimed version does |
| SSH decoy | OpenSSH 9.6p1, hydra 9.5, nmap 7.94, sshpass, libssh and libssh2 | Every key exchange, host key, cipher and MAC offered; a password list; `ssh2-enum-algos`, `ssh-hostkey`, `ssh-auth-methods` | All understood it as OpenSSH, none got in, every password was recorded. Half a million fuzzed conversations without a panic |
| Limited agent service | systemd 255 | Every listener, file watching, decoy hosts, packet capture, self-update and the roll back of a build that dies at start | All work; `systemd-analyze security` 2.9 (OK), 9.6 (UNSAFE) before. Other distributions were not tried |
| Planted share password | Samba's `smbclient` 4.19 | The password read from the placed file, used on the SMB decoy | `breadcrumb-followed`, critical, naming the host it was stolen from |
| Ten minutes without a manager | The same agent, restarted halfway | 40 sign-ins with a user name each while the manager was down | All 40 arrived within a minute of its return, none twice, as one incident. The manager was away for 9 minutes 26 seconds |
| Rolling back | 0.2.4rc2's manager on the backup taken before the upgrade, the agent left at 0.2.4 | Restore, start, every decoy asked again | Failed at first: the agent went on sending what 0.2.4 had asked for, and rc2 refused every report. Fixed: it is refused once, falls back and is healthy without a restart |
| Wazuh rules | `wazuh/wazuh-manager:4.14.1` | The records of every kind through `wazuh-logtest` | One alert an incident; health records alert ([Wazuh](wazuh.md)) |
| Google Cloud identity | A stand-in for the metadata server | The token request, its header, a server that is none | Passed. **Not run on Google Cloud** |

### What these runs changed

| Found by | What was wrong | Now |
|---|---|---|
| The restore on a new host | The backup's `manager/pg.pass` (the old install's database password) was copied in as the docs said, but the new database had the new install's: the manager could not connect and every page answered 500 | `restore` gives the database role the backup's password, so the whole `manager/` folder can be copied |
| The restore on a new host | The bundled sensor's key was the new install's, but the restored database knew the old one: the sensor was refused, stopped its decoys and said nothing | Backups hold the bundled sensor's `sensor.key` and `sensor.toml`, the restore steps copy `sensor/` too, and a sensor whose key is refused logs it once |
| Let's Encrypt through Caddy | Caddy's fixed address on the `public` network was handed to the manager, which starts first: **every install with `DF_PUBLIC_HOST` failed to start Caddy** | The network gives dynamic addresses from `.128` up only, and is a /24, so managers can be scaled and `run` beside them |
| Suricata over adb's own traffic | The adb rule never fired: it wanted `OPEN` as the stream's first bytes and `shell:`, but a real client sends `CNXN` first and `shell,v2,...:` | The rule matches an `OPEN` message by its magic, then `shell` and a download |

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

## On your own systems: what is not verified yet

What a container or a hosted CI runner cannot do needs a real machine. Each list below is for one system; run it
top to bottom and send back the lines marked **Paste back**. Use throwaway accounts and names: everything here can be
deleted afterwards.

### The decoys' own process on Windows and macOS (0.2.5-hotfix)

CI starts the real Windows service and sees its decoys in a process without rights; it serves none in that run. On a Mac nothing of this has run.

1. Install an agent from the console on a Windows machine, and on a Mac if you have one, with one protocol decoy in its plan.
2. **Paste back:** what the agent's **Status** tab says under **Decoys**, and whether a sign-in on that decoy from another machine raises an incident.

### Linux server with a domain (VER-001, VER-002, VER-003, VER-011, VER-013, VER-017)

Needs a VPS (2 vCPU, 4 GB) with ports 80 and 443 open, Docker with Compose, and a DNS name you control. For the
Cloudflare part, a Cloudflare account with the name on it.

1. Point an A record, for example `df.example.com`, at the server. Then install with automatic HTTPS:
   `curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh | DF_PUBLIC_HOST=df.example.com DF_PROFILE=research sh`
2. Finish the setup in the console (through an SSH tunnel to port 19720), then **Settings, Reachability, Run the self-test**.
   **Paste back:** the self-test result, and `echo | openssl s_client -connect df.example.com:443 -servername df.example.com 2>/dev/null | openssl x509 -noout -issuer -dates`.
3. From another machine: make a URL token in the console and open it with `curl`. **Paste back:** the source address the
   token's hit shows, and the other machine's public address (`curl -s https://ifconfig.me`). They must be the same.
4. Backup and restore on a second, empty server (or a second folder): `sh scripts/verify-restore.sh . /tmp/df-restore` from a
   checkout of the tag, with `sshpass` installed and ports 19720 to 19722 free. **Paste back:** its whole output.
5. Cloudflare Tunnel: make a named tunnel in the Cloudflare dashboard with the public hostname's service
   `http://public:18720`, then install a second stack with `DF_TUNNEL=1 DF_TUNNEL_TOKEN=... DF_PUBLIC_HOST=<that name>`.
   Repeat steps 2 and 3 through the tunnel. **Paste back:** the self-test result and both addresses.
6. MISP, if you run one: **Settings, Feeds**, make a feed token, add the feed in MISP (**Sync Actions, Feeds, Add Feed**, type
   MISP, URL `https://df.example.com/api/v1/feeds/misp/`, header `Authorization: Bearer <token>`), then **Fetch and
   store all feed data**. **Paste back:** the number of events MISP shows for the feed, and one event's tags.
7. A firewall, if you have one: PAN-OS (**Objects, External Dynamic Lists**, type IP List) or FortiGate (**Security Fabric,
   External Connectors, IP Address**) pointed at `https://df.example.com/api/v1/feeds/blocklist/<name>.txt` with Basic
   authentication (any user name, the feed token as password). **Paste back:** the list's entry count and any error the
   firewall shows.
8. Capacity across hosts: a second server running only PostgreSQL, two manager servers behind one load balancer, and
   `scripts/loadtest.py` from a fourth machine with `prepare --sites 10` ([Scale](scale.md)). **Paste back:** the `run`
   output for one manager and for two.

### Windows PC or VM (VER-004, VER-005, VER-007, VER-008, VER-015, VER-016)

Needs Windows 10 or 11 with an administrator account, on the same LAN as a spare IPv4 address, and Npcap
(<https://npcap.com>) for decoy hosts. The manager is the Linux server above.

1. In the console, **Agents, Add**, Windows: run the script in an elevated PowerShell. Then pin the rc1 agent so the
   manager updates it: stop the service, replace `deceptionfield-agent.exe` with the 0.2.4rc1 release asset, start it.
   **Paste back:** after two minutes, the agent's **Status** tab: **Last update** and the version.
2. A bad download: **Settings, Agents, Download mirror** pointed at a folder that serves any other program under the
   agent's name, then pin rc1 again. The hash comes from the manager, so the agent must refuse the file before it swaps
   anything. **Paste back:** **Last update** and `Get-Content $env:ProgramData\Deceptionfield\agent.log -Tail 20`. Clear the
   mirror afterwards. (Rolling back a binary that runs but never syncs is covered by `internal/update`'s tests on
   Linux and Windows in CI; it cannot be provoked from the console.)
3. Decoy hosts: in the client's plan, add a decoy host on a free LAN address, apply, then from another machine on the LAN
   `ping` it and `nmap -sS -p 22,445,3389 <address>`. **Paste back:** both outputs, and the incident's evidence.
4. Persona TTL: from the other machine, `ping -c 3 <decoy host>` (Linux) or `ping -n 3` (Windows). **Paste back:** the TTL.
5. Registry breadcrumbs: add a PuTTY and a WinSCP breadcrumb to the plan. Before applying, run
   `reg export HKCU\Software\SimonTatham before.reg`; apply, check the sessions in PuTTY and WinSCP, then remove them
   from the plan and run `reg export HKCU\Software\SimonTatham after.reg`. **Paste back:** `fc /b before.reg after.reg`.
6. SMB: with an SMB decoy and research capture, from another Windows machine `copy C:\Windows\win.ini \\<decoy>\backups\`.
   **Paste back:** the incident's evidence and whether the upload is under **Payloads**.
7. A hardware security key: **Account, Add a security key**, then sign out and in with it. **Paste back:** the key's model
   and whether both worked.

### Google Cloud (MSSP-L30)

Needs a project where you may turn on Data Access audit logs, and a [connector](cloud-tripwires.md#gcp) that reads it.

1. Make a [bait secret and a bait bucket](cloud-tripwires.md#a-bait-secret-and-a-bait-bucket), and read each once with another account:
   `gcloud secrets versions access latest --secret NAME` and `gcloud storage ls gs://NAME`. **Paste back:** the two
   incidents, or that none came within ten minutes.
2. In Logs Explorer, open the entry of each read and copy it as JSON. **Paste back:** both, with names, project and
   addresses blanked but the shape of `resourceName` kept.

### Mac (VER-004, VER-005, VER-006, VER-015)

Needs macOS 14 or later with an administrator account.

From 0.2.5 CI no longer runs on a Mac: it builds the macOS agent and checks that its code and tests compile. Before a
release that changes the agent, run its tests on one: `cd agent && go vet ./... && go test ./...`.

1. Install the agent from **Agents, Add**, macOS, then pin the rc1 binary as for Windows (step 1).
   **Paste back:** **Last update** and `sudo launchctl print system/com.deceptionfield.agent | head -20`.
2. File-open detection: give the agent's binary **Full Disk Access** (System Settings, Privacy and Security), place a decoy
   file through the plan, and open it in TextEdit (Full Disk Access goes to `/usr/local/bin/deceptionfield-agent`). **Paste back:** the incident and `log show --last 5m --predicate 'process == "eslogger"' | tail -5`.
3. Decoy hosts and the persona TTL as for Windows (steps 3 and 4). **Paste back:** the same.

### Azure (VER-010)

Needs a subscription with a Log Analytics workspace (Sentinel's), the az CLI and the right to register an app.

1. `az login`, then `sh scripts/azure-sentinel-setup.sh <resource group> <workspace>` from a checkout of the tag. It prints
   a `[destination_profiles.sentinel]` table and writes `sentinel.secret`.
2. Put the table in `manager.toml`, the secret in `secrets/sentinel.secret` next to it, restart the stack, add the
   destination in the console and press **Send test**. Wait five minutes, then in the workspace run
   `DeceptionfieldEvents_CL | take 5`. **Paste back:** the test's result line and the query's rows (or its error).
3. Trip a decoy and run `DeceptionfieldEvents_CL | where Kind == "notice" | take 5`. **Paste back:** the rows.
