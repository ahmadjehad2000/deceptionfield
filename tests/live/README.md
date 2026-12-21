# Live tests

Tests in this directory send to real software. None of them runs in the normal test run or in CI: every test is
skipped unless its environment variables are set.

There are two kinds.

- **`test_stack_*.py`** run against the vendors' own software in containers on your machine. No account is
  needed. `docs/verification.md` records what they showed.
- **`test_live_*.py`** run against a real account of yours. Each makes one artefact that is plainly a test
  (`Deceptionfield test notice`, marked `test: true`) and takes it away again where the vendor's API can.

No test prints a credential. Values come from the environment, are written to a temporary file the way a host
profile's `*_file` secrets are, and are deleted with the test's temporary directory.

## The local vendor stack

Needs Docker with about 7 GB of memory for everything; start only the parts you want to use less.

```sh
uv run python tests/live/stack.py up                 # everything
uv run python tests/live/stack.py up splunk syslog   # or some of: splunk elastic elastic8 opensearch syslog wazuh smtp ad
DF_LIVE_STACK=1 uv run pytest -q tests/live -k stack
uv run python tests/live/stack.py versions           # the images and digests in use
uv run python tests/live/stack.py down               # removes every container, network and volume it made
```

Everything the stack creates is named `dfv-*`. `up` writes `tests/live/.stack/` (git-ignored): a certificate
authority, a server certificate and a random password per service. A test whose container is not running is
skipped, so a partial stack is fine. The tests use the test database like every other test.

| Service | Software | What the tests do |
|---|---|---|
| `splunk` | Splunk Enterprise 10.6.2.5 (trial licence, accepted by the compose file's `SPLUNK_GENERAL_TERMS`) | HEC over TLS, then Splunk's search API |
| `elastic`, `elastic8` | Elasticsearch 9.6.0 and 8.19.26, security and TLS on | Bulk index with a least-privilege API key, then read back |
| `opensearch` | OpenSearch 3.10.1, security plugin off | The same bulk request |
| `syslog` | syslog-ng 4.13.1 and rsyslog 8.2410.0 | RFC 5424 over UDP, TCP and TLS, both framings |
| `wazuh` | Wazuh manager 4.14.11 | Its syslog input over TCP, read back from the archive |
| `smtp` | Postfix 3.10.15 with Cyrus SASL | STARTTLS and AUTH, then the delivered message |
| `ad` | Samba 4.21.9 as an Active Directory domain controller; MIT Kerberos 1.21.3 and impacket 0.13.1 as the intruder | A service ticket for the honey account's SPN, a failed logon, the DC's audit records through the ingest route |

Using Splunk's image means accepting Splunk's general terms for a trial licence; leave `splunk` out if you do
not.

## Other software on your machine

- **A self-hosted model.** With Ollama running and a model pulled, `DF_LIVE_OLLAMA_URL=http://127.0.0.1:11434
  DF_LIVE_OLLAMA_MODEL=qwen2.5:0.5b uv run pytest -q -s tests/api/test_reply_relay.py -k real_self_hosted` asks it for a
  reply on every decoy surface through the ai-worker's relay, within the decoys' 3-second budget, and prints each.
- **A MISP feed.** `python -I tests/live/misp_feed_check.py FOLDER` holds a feed's `manifest.json`, events and
  `hashes.csv`, saved in FOLDER, against PyMISP (install it in a virtual environment of its own).
- **Attack tools.** `DF_ATTACK_TOOLS=1 go test -run TestAttackToolsForSuricata -v ./internal/listener/` (in `agent/`)
  runs redis-cli, the docker CLI, curl, psql, the MySQL client and adb against the decoys; capture the loopback
  interface meanwhile to renew `tests/fixtures/suricata/`.
- **Backup and restore.** `sh scripts/verify-restore.sh . WORKDIR` installs, backs up, destroys and restores two stacks
  ([verification](../../docs/verification.md)).

## Real accounts

Set the variables of the accounts you have and run:

```sh
uv run pytest -q tests/live -k live -rs
```

`-rs` lists what was skipped and which variable it wanted. Use a trial, sandbox or test instance, never a
production one, and a credential made for this test that you delete afterwards.

### Chat and paging

| Test | Account | Variables | Least privilege | Cleanup |
|---|---|---|---|---|
| Slack | Any workspace (free plan) where you may add an app | `DF_LIVE_SLACK_WEBHOOK` | An app with only the *Incoming Webhooks* feature, added to one test channel | The message stays: delete it by hand |
| Teams | Microsoft 365 with Teams and Power Automate (a Microsoft 365 Developer Program sandbox or a business trial) | `DF_LIVE_TEAMS_WEBHOOK` | A *Post to a channel when a webhook request is received* workflow on one test channel, callable by anyone with the URL | The card stays: delete it by hand |
| PagerDuty | Free plan or trial | `DF_LIVE_PAGERDUTY_KEY`; `DF_LIVE_PAGERDUTY_URL` for the EU region (`https://events.eu.pagerduty.com/v2/enqueue`) | An *Events API v2* integration key on a test service with no escalation to people | The test resolves its alert |
| Opsgenie / Jira Service Management | An existing Opsgenie account (Atlassian sells no new ones), or Jira Service Management with Operations | `DF_LIVE_OPSGENIE_KEY`; `DF_LIVE_OPSGENIE_URL` for the EU instance (`https://api.eu.opsgenie.com`) or Jira Service Management (`https://api.atlassian.com/jsm/ops/integration`) | An *API* integration on a test team, with create-and-update access; read access as well lets the test read the alert back | The test closes its alert |

### SIEM

| Test | Account | Variables | Least privilege | Cleanup |
|---|---|---|---|---|
| Splunk | Splunk Cloud Platform trial, or your own Splunk Enterprise | `DF_LIVE_SPLUNK_URL` (the collector's `/services/collector/event`), `DF_LIVE_SPLUNK_TOKEN`; optional `DF_LIVE_SPLUNK_INDEX`, `DF_LIVE_SPLUNK_CA_FILE` (a trial stack's collector has a certificate no public authority signed), `DF_LIVE_SPLUNK_ALLOW_PRIVATE=1` for a private address; to search for the event, `DF_LIVE_SPLUNK_API_URL` (the management port) and `DF_LIVE_SPLUNK_API_TOKEN` | A HEC token allowed to write to one test index only. The search token: a user whose role may search that index | Splunk keeps the event until the index ages it out |

### PSA

Each test makes one ticket named `[DF-INC-<uuid>] Deceptionfield test notice`, notes it, closes it, reopens it,
closes it again and deletes it where the API can.

| Test | Account | Variables | Least privilege |
|---|---|---|---|
| HaloPSA | The free trial | `DF_LIVE_HALOPSA_URL` (`https://<name>.halopsa.com`), `DF_LIVE_HALOPSA_AUTH_URL` (`https://<name>.halopsa.com/auth/token`, with `?tenant=<name>` on a hosted instance), `DF_LIVE_HALOPSA_CLIENT_ID`, `DF_LIVE_HALOPSA_CLIENT_SECRET`, `DF_LIVE_HALOPSA_TICKETTYPE_ID`, `DF_LIVE_HALOPSA_CUSTOMER_ID`, `DF_LIVE_HALOPSA_CLOSE_STATUS`, `DF_LIVE_HALOPSA_REOPEN_STATUS` | An API application with the *Client ID and Secret (Services)* method, logging in as an agent whose role may read and edit tickets of one test customer. The test deletes its ticket; without that right the closed ticket stays |
| ConnectWise PSA | A ConnectWise instance you may test on (there is no public trial) and a `clientId` from the ConnectWise developer network | `DF_LIVE_CONNECTWISE_URL` (`https://<site>/v4_6_release/apis/3.0`), `DF_LIVE_CONNECTWISE_COMPANY_ID`, `DF_LIVE_CONNECTWISE_PUBLIC_KEY`, `DF_LIVE_CONNECTWISE_PRIVATE_KEY`, `DF_LIVE_CONNECTWISE_CLIENT_ID`, `DF_LIVE_CONNECTWISE_BOARD_ID`, `DF_LIVE_CONNECTWISE_COMPANY` (the company identifier), `DF_LIVE_CONNECTWISE_CLOSE_STATUS`, `DF_LIVE_CONNECTWISE_REOPEN_STATUS` (status names on that board) | An API member whose security role has only *Service Desk > Service Tickets* (add, edit, inquire; delete lets the test remove its ticket) on one test board |
| Autotask PSA | An Autotask sandbox or instance you may test on (there is no public trial) | `DF_LIVE_AUTOTASK_USERNAME`, `DF_LIVE_AUTOTASK_INTEGRATION_CODE`, `DF_LIVE_AUTOTASK_SECRET`, `DF_LIVE_AUTOTASK_QUEUE_ID`, `DF_LIVE_AUTOTASK_COMPANY_ID`, `DF_LIVE_AUTOTASK_PRIORITY`, `DF_LIVE_AUTOTASK_CLOSE_STATUS`, `DF_LIVE_AUTOTASK_REOPEN_STATUS`; optional `DF_LIVE_AUTOTASK_URL` (`https://webservices<N>.autotask.net/ATServicesRest/V1.0`), found from the username when absent | A resource with the *API User (system)* security level and a tracking identifier. Autotask's API deletes no ticket: the closed test ticket stays |

### Cloud and identity

Each test first proves the reader: the connector ends `ok` after reading the provider's real answer. With a
honey identity as well, it waits for a real use of it to arrive as a hit (`DF_LIVE_WAIT_MINUTES`, default 20:
providers deliver their logs minutes late).

| Test | Account | Variables | Least privilege | The honey identity |
|---|---|---|---|---|
| AWS CloudTrail | Any AWS account; the free tier is enough | `DF_LIVE_AWS_ACCESS_KEY_ID`, `DF_LIVE_AWS_SECRET_ACCESS_KEY`, `DF_LIVE_AWS_REGION`; optional `DF_LIVE_AWS_HONEY_ACCESS_KEY_ID`, `DF_LIVE_AWS_HONEY_SECRET_ACCESS_KEY` | The reader: an IAM user whose only policy allows `cloudtrail:LookupEvents` on `*` | An IAM user with no policy at all and one access key. The test calls `sts:GetCallerIdentity` with it once, which needs no permission and changes nothing. Delete both users afterwards |
| Entra ID sign-in log | A tenant with Entra ID P1 or P2 (the sign-in log API needs it; a Microsoft 365 Developer Program sandbox or a P2 trial has it) | `DF_LIVE_ENTRA_TENANT`, `DF_LIVE_ENTRA_CLIENT_ID`, `DF_LIVE_ENTRA_CLIENT_SECRET`; optional `DF_LIVE_ENTRA_HONEY_USER` | An app registration with the one application permission `AuditLog.Read.All`, admin consent given, and a client secret | A user with no role and no licence. Try to sign in as it (a wrong password is enough) within the hour before the run, then set its user principal name |
| Google Cloud audit logs | Any project; the free tier is enough | `DF_LIVE_GCP_PROJECT`, `DF_LIVE_GCP_SERVICE_ACCOUNT_FILE` (the reader's JSON key); optional `DF_LIVE_GCP_HONEY_SERVICE_ACCOUNT` | The reader: a service account with `roles/logging.privateLogViewer` on the project | A service account with no role and one key. Turn on *Data Access* audit logs for the API you will call, use the key once (`gcloud auth activate-service-account`, then any read), then set its email |

## Other opt-in checks outside this directory

- `tests/test_psa_contract.py` holds every request the PSA adapters send against the vendors' OpenAPI
  descriptions. Set `DF_PSA_SPECS` to a directory holding them; the test's docstring says where each comes from.
- `tests/test_ad_forwarder.py` runs the AD kit's forwarder script under PowerShell over Microsoft's documented
  event XML. It runs wherever Windows PowerShell or PowerShell 7 is installed on Windows, and is skipped
  elsewhere.
