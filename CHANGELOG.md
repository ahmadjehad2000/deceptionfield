# Changelog

## 0.2.2

Released 2026-12-19.

### Added

**Install and releases**

- A published image. The release workflow builds the manager image for linux/amd64 and linux/arm64, pushes it to `ghcr.io/ahmadjehad2000/deceptionfield`, signs it with keyless cosign and attaches a CycloneDX SBOM and build provenance. The install is one command; see [Install](docs/install.md).
- The installer checks the image's signature when cosign is installed, on the exact digest it pulled, and installs nothing if the check fails. `DF_VERIFY=1` refuses an install without the check, `DF_VERIFY=0` skips it, and `DF_COSIGN` names the cosign program.
- Each GitHub release carries the agent for five platforms with `agent-SHA256SUMS`, the wheel, the source archive and the SBOM with `SHA256SUMS`, `install.sh`, and a cosign bundle for each list and for the installer. The agent binaries are the ones inside the image. The release workflow installs from the image it has just pushed, with the signature check required, before it attaches anything.
- CI runs the trip test (a real manager on PostgreSQL, the agent built for the runner, a decoy touched, the finding and its incident read back from the API) on Linux, Windows and macOS on every push, next to the installer test against the image it builds.

**Evidence**

- `GET /api/v1/findings/{id}/evidence`: what a finding was raised on, as typed facts for each kind of decoy and tripwire. The console's incident page shows it in an evidence panel, with a download of the handoff packet. See [Finding evidence](docs/api.md#finding-evidence).
- A decoy keeps what the source sent, so an incident shows what the intruder did. An HTTP decoy keeps the request (path, query parameter names, seven headers, the size, SHA-256 and a 256-character excerpt of the body) and the user name of a sign-in tried by HTTP Basic authentication or a posted form. A TCP decoy keeps the first bytes the client sends (excerpt, hex, SHA-256, sizes and duration); an SSH decoy the client's version line. A password is never stored: the agent sends only its length and 8 hex digits of its SHA-256, and the manager stores those under a key of its own, so a repeat of one guess is recognisable and nothing stored can be tested against a word list. Excerpts are redacted on the agent and again on the manager. Everything is bounded on the agent and again on the manager; see [What a decoy keeps](docs/agent.md#what-a-decoy-keeps).
- Two rules: `decoy-credential-tried` (high) for a sign-in tried on a decoy and `decoy-service-data` (low) for data sent to a TCP decoy. A connection that sends nothing raises nothing, as before. A request with a method other than GET or HEAD is still refused with 405 and is now recorded. An automation exception with the reason `scheduled scanner` covers both rules for its address on every listener of the sensor.
- A honey LLM key's hit keeps the model asked for and the number of messages and tools, never a message. A decoy agent's task keeps the size of its message. An AWS hit keeps who CloudTrail says called; an Entra hit the sign-in's location and device.
- The handoff packet and observation records carry what a decoy kept. A notice's OCSF finding names the user name tried (`evidences[0].actor.user.name`) and the model asked for.
- Migration `0034_observation_detail` adds one nullable column. Agents and sensors older than 0.2.2 keep working and send no detail; a 0.2.2 agent sends none to an older manager.

**Integrations**

- `ca_file` on the `splunk_hec`, `elastic` and `webhook` profiles, for a destination whose certificate comes from a private authority. A certificate that fails its check reads `Destination certificate not trusted` in the delivery log, for every destination type.
- `framing = "newline"` on the syslog profile, for a Splunk TCP input and a Wazuh manager.
- A live-test harness (`tests/live/`): a local stack of vendor software (Splunk, Elasticsearch, OpenSearch, syslog-ng, rsyslog, Wazuh, Postfix, a Samba domain controller) and tests that run against a real account when its variables are set. [Verification](docs/verification.md) records what each integration was run against.

### Changed

- Every database object carries the product's name: tables, sequences, indexes, constraints, triggers and the application label are `deceptionfield_*` (indexes and triggers the models name themselves are `df_*`). See the upgrade notes below.
- In an incident's `timeline`, `evidence` is now the path of the finding's evidence in the API (`/api/v1/findings/<id>/evidence`); it was the path of an HTML page. Each entry also has `canary` and `token`. An incident has `client_name`, and a canary hit names its `incident`.
- A token's label and identifier are no longer given to a reader whose strongest role on the site is viewer (the client portal): they are null in a finding's evidence, in an incident's timeline, on the observation page and in the handoff packet, and such a reader does not get who an AWS log event's caller was.
- The handoff packet downloads as `INC-<incident>-finding-<id>-handoff.json`, and its schema id is `deceptionfield.handoff/1`.
- Finding references read `DF-<id>`, in the manager pages and the handoff packet.
- Splunk HEC events carry `host`, the manager's hostname.
- An Elasticsearch cluster that refuses a whole bulk request (a wrong or under-privileged key) rejects the records with `Bulk HTTP <status>`, where the delivery log shows it and a replay sends them again once the key is right. The console's test of a cluster whose index does not exist yet reads `Reachable; the first record creates the index`.
- A cloud connector records every readable record of a poll, counts each record it cannot read, and shows the poll as `failing: Provider answer malformed` until a clean one.
- The design tokens are `--df-*` CSS custom properties.
- A decoy web listener's session cookie is `df_session`, and the commissioning check marker is `df_check`.
- The CLI reads a new user's password from `DF_NEW_PASSWORD`.
- `deceptionfield-verify-update` expects `deceptionfield-<version>` file names for every version.
- The package description, the supported-versions table and the roadmap describe the current product.

### Fixed

- Windows file-open detection. The agent's Security-log reader now asks for events before it first waits, so opens of a decoy file are reported. The agent reports `watching` only after the log has delivered a read the agent made itself, and reports `unavailable` with a reason otherwise.
- A Windows agent whose watcher was still starting sent a sync report the manager refused; the report now carries a reason only with `unavailable`.
- Autotask: a ticket is created with the required `dueDateTime` and a note with `ticketID`; a refusal that Autotask returns as HTTP 500 with an `errors` list is a rejection and is no longer retried; the search for an incident's ticket uses `contains` on the marker's text.
- HaloPSA: the search for an incident's ticket uses `search_summary` with paging.
- Slack: a long incident title is cut to fit a section block's 3,000 characters, never inside an escape. Opsgenie: `description` is capped at 15,000 characters.
- Email: the `Date` header carries `+0000`.
- The Active Directory forwarder writes event times with the invariant culture, so a domain controller with other regional settings posts usable events.

### Removed

- The alternative command names and the alternative config variable from before the product was renamed. Use `deceptionfield`, `deceptionfield-verify-update` and `DECEPTIONFIELD_CONFIG`.
- Files of earlier internal releases that were not part of the product.

### Upgrading from 0.2.1

1. Back up the database and the state directories ([Configuration](docs/configuration.md#backup)).
2. Stop the stack, and set `DF_IMAGE=ghcr.io/ahmadjehad2000/deceptionfield` and `DF_VERSION=0.2.2` in the install directory's `.env` (or build the 0.2.2 image from a checkout, as before).
3. Run `migrate` once with the new image, then start the stack:

   ```sh
   cd ~/deceptionfield
   docker compose down
   docker compose pull manager
   docker compose run --rm manager --config /config/manager.toml migrate
   docker compose up -d
   ```

`migrate` renames the existing database objects in place the first time it runs on a 0.2.1 database: every table, sequence, index, constraint, trigger and trigger function, and the application's rows in Django's migration and content-type tables, in one transaction and before anything else is applied. No row is rewritten, and a failure leaves the database as it was. The command prints how many objects it renamed; running it again renames nothing. `setup` runs the same step.

A 0.2.1 image cannot run against an upgraded database: it looks for the tables under their former names. To go back to 0.2.1, restore the backup from step 1; do not run 0.2.1's `migrate` or `setup` against an upgraded database.

Enrolled agents and sensors keep their credentials and keep reporting. A 0.2.1 agent sends no request detail; replace it with the 0.2.2 binary to get it, and for file-open detection on Windows.

Three things do not carry over: a decoy web session that is open during the upgrade starts again, a commissioning check link issued before the upgrade must be issued again, and a saved link or search for a finding by its old reference must use `DF-<id>`. API clients that read `timeline[].evidence` or a token's label as a viewer should read the changes above.

## 0.2.1

- First public release: the multi-tenant manager and console, the Go agent and the Docker sensor, canary tokens, cloud, identity and AI-agent tripwires, incidents with notifications and PSA tickets, monthly client reports, usage metering, optional AI summaries and the MCP server.
