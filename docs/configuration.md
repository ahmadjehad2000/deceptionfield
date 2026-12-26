# Configuration

The manager reads one TOML file, `manager/manager.toml` in the install directory (owned by uid 10001, mode 0600: edit it with `sudo` or a root container, see [install](install.md#files-and-permissions)). `init` writes it; paths in it are relative to its directory. Set `DECEPTIONFIELD_CONFIG` to its path when you run the manager yourself, or pass `--config` to the CLI.

## Settings in the console

Everything below except `secret_file` and `[postgres]` can be set by an MSSP admin in the console, on **Settings**, without editing this file or restarting the manager. Each setting shows where its value comes from:

| Source | Meaning |
|---|---|
| Set in manager.toml | The file sets it (or, for the canary keys, `.env`). It is shown locked: the file wins. Remove it from the file to manage it in the console. |
| Set here | Saved in the console, in the database. **Reset** goes back to the default. |
| Default | Neither sets it. |

Secrets typed in the console (API keys, client secrets, webhook URLs, CA certificates) are stored encrypted under `secret_file` and never shown again; in a section, a `*_file` field takes the text itself. A CA certificate is pasted whole, with its line breaks, and is checked before it is saved. Lists are separated by commas; a map (single sign-on's subjects) is one `key = value` per line, and the key may hold `=` itself. What you have typed in one setting stays while you save another. Every change is in the audit log (`setting.change`, `setting.reset`), never with a secret's value. A change reaches every manager and worker process within 10 seconds; the few that need a service restarted say so.

| manager.toml | Console |
|---|---|
| `public_url`, `hosts`, `secure_cookies`, `trusted_proxies` (and the canary link base and DNS zone) | Settings, Reachability |
| `[peer_lists]` | Settings, Organization |
| `[organization]` (single sign-on) | Settings, Sign-in |
| `[capture]`, `[research]` | Settings, Capture and research |
| `[fetch]` (and its key files) | Settings, Payload fetching |
| `[enrich]` | Settings, Enrichment |
| `[ai.*]`, `ai_daily_calls`, `[replies]` | Settings, AI |
| `[cloud.*]` | Settings, Cloud connectors |
| `[destination_profiles.*]` | Settings, Destinations |
| `[intelligence.*]`, `[feeds]` | Settings, Threat intel |
| `report_font` | Settings, Reports (upload the font) |
| `agent_download_base`, `sensor_image`, `[agents] auto_update` | Settings, Agents |
| `[updates] check` | Settings, Health and backups |

Set only in the console (no TOML key): the health notice settings (`health.notify`, `health.hold_minutes`, `health.history_days`) and the backup schedule (`backups.keep`, `backups.hour`), both under Health and backups; the self-test's resolver (`reachability.resolver`, Reachability); the destination reports are emailed through (`reports.email_destination`); session recording for replay (`research.replay`, Capture and research; [Session replay](session-replay.md)); the campaign settings (`campaigns.*`, Threat intel; [Campaigns](campaigns.md)); and the blocklists and feed tokens of the pull-only exports ([Feeds](feeds.md)), which are records rather than settings.

Shown but set only by the deployment: the volume paths (`pcap_dir`, `samples_dir`, `data_dir`), `DF_CANARY_DNS_ZONE` and install-wide `[destinations]`.

The `manager.toml` that `init` writes already sets `hosts`, and on a default install (`DF_FETCH=1`) `[fetch] enabled` and `egress`, so these start locked. So do `public_url` and `secure_cookies` with a public entry point, and `[capture] default` with `DF_CAPTURE=standard`. Remove a line from the file and restart the manager and the workers to manage that value in the console.

## Manager

```toml
secret_file = "manager.key"
hosts = ["127.0.0.1", "localhost"]   # allowed Host headers
secure_cookies = false               # set true behind HTTPS
[postgres]
name = "deceptionfield"
host = "postgres"
port = 5432
user = "df"
password_file = "pg.pass"
```

- `secret_file`: the signing secret. Keep it private and back it up with the database.
- `secure_cookies`: set to `true` behind an HTTPS entry point.
- `public_url`: optional, such as `"https://df.example.com"`. The manager address written into [deployment kits](api.md#deployment-and-trip-test). Remote sensors need the manager reachable at this address, and its host name must be listed in `hosts`. Without it, a kit uses the address of the request that made it. If the address is a loopback one (`localhost`, `127.0.0.0/8` or `::1`), as on a default install, the kit's command runs the sensor with `--network host`; that works only on Linux and only on the manager host.
- `sensor_image`: optional. The container image named in a deployment kit's command; the default is `ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix`.
- `report_font`: optional. The path of a TrueType font file (`.ttf`), relative to the config file's directory, used for the text of [monthly reports](reports.md#fonts). Without it reports use the built-in Helvetica, which draws Latin-1 text only; set it when client or organization names use another script. A character the font lacks is printed as `?`. The worker (and the `report` command) reads it for each report, so a changed font applies to the next report without a restart. A path that cannot be loaded fails every report with `Render failed`.
- `[organization]`: optional single sign-on. Set an HTTPS `issuer`, `client_id`, a local `secret_file`, a fixed HTTPS `redirect_uri` ending in `/organization/callback/`, and an `[organization.subjects]` map from provider subject to an existing local username.
- `[peer_lists]`: optionally maps a site name to a local newline-delimited IP list used to enrich observations (`north = "peers/north.txt"`), or to the addresses themselves (`north = ["192.0.2.10"]`). In the console you enter the addresses.

### Destinations

Each `[destinations.NAME]` exports events.

```toml
[destinations.archive]
type = "ndjson"
path = "archive.ndjson"

[destinations.siem]
type = "elastic"
url = "https://elastic.example:9200"
index = "deceptionfield"
key_file = "elastic.key"   # optional API key
ca_file = "example-ca.pem" # optional: the authority that signed a self-hosted cluster's certificate
```

`type` may also be `syslog` or `splunk_hec`, with the fields listed in [Notifications](notifications.md#channels-and-profile-fields). That page also covers `ca_file` for a destination with a certificate from a private authority, and syslog `framing` for a Splunk TCP input or Wazuh. These destinations are install-wide: they receive every client's observation records.

For an Elasticsearch destination, check that an event arrived with `deceptionfield --config manager.toml verify NAME SENSOR EVENT_UUID`. Fix a permanent rejection before replaying a record from the console. TAXII export runs in the optional `intel-worker`.

### Cloud connectors

Each `[cloud.NAME]` block is a read-only connector to one client's AWS, Azure or GCP account, polled once a minute by the optional `cloud-worker` process (`docker compose --profile cloud up -d cloud-worker`) for uses of that client's honey credentials and accounts. The blocks, their credential files and the least-privilege policy for each provider are in [Cloud tripwires](cloud-tripwires.md).

### Destination profiles

Each `[destination_profiles.NAME]` approves one endpoint that people may then use for a destination in the console (a client's Destinations and routing, or Operations, Site destinations) or the API. They choose the profile by name and never see or change what it holds.

```toml
[destination_profiles.soc-hook]          # organization scope: incident notices of every client
type = "webhook"
url = "https://soc.example.com/hooks/deceptionfield"
secret_file = "soc-hook.secret"

[destination_profiles.example-tickets]   # client scope: only the clients listed
type = "halopsa"
url = "https://example.halopsa.com"
auth_url = "https://example.halopsa.com/auth/token"
client_id = "0f6c0d2e"
client_secret_file = "halo.secret"
clients = ["example"]

[destination_profiles.hq-siem]           # site scope: observation records of the sites listed
type = "syslog"
host = "siem.example.com"
port = 6514
transport = "tls"
sites = ["example-hq"]
```

- `type` and its fields: see [Channels and profile fields](notifications.md#channels-and-profile-fields). An unknown field is refused when a destination is saved.
- Scope: a profile with `sites` serves those sites' record destinations; one with `clients` serves those clients' notice destinations; one with neither serves organization notice destinations, and in single mode also any site's record destinations.
- `*_file` fields name files holding one secret each, relative to this file's directory. They are read at send time and never stored or shown. In **Settings, Destinations** such a field takes the secret itself, stored encrypted and never shown again.
- `allow_private = true` lets the destination resolve to a loopback, RFC 1918, CGNAT or IPv6 unique-local address; `allow_http = true` lets its URL be `http://`. Both are `false` unless set. See [Outbound rules](notifications.md#outbound-rules).
- The manager and the worker read `manager.toml` at start: restart both after changing a profile there. A profile changed in Settings needs no restart. A destination keeps the profile's values as they were when it was last saved, so save it again to take up a changed endpoint. Removing a profile does not stop a destination that uses it; disable the destination.
- `public_url` (above) makes the incident link in a notice absolute.

### AI providers

Optional. Each `[ai.<name>]` table (or a profile added in **Settings, AI, AI providers**) is a provider the organization may pick under **Settings, AI, Provider in use** (or `PATCH /api/v1/org`); none is used until someone does. What is sent, and when, is in [AI](ai.md).

```toml
ai_daily_calls = 200          # per client per UTC day; this is the default

[ai.hosted]
type = "openai"
model = "your-model"
key_file = "secrets/ai-key"

[ai.local]
type = "ollama"
url = "http://ollama.internal:11434"
model = "your-model"
allow_private = true
allow_http = true
```

| Field | `openai` | `ollama` |
|---|---|---|
| `url` | default `https://api.openai.com`; any server with `/v1/chat/completions` and a JSON-schema response format | required |
| `model` | required | required |
| `key_file` | optional | optional |
| `hosted` | default `true` | default `false` |

- `<name>` follows the manifest name rule, at most 50 characters, and is not `none`.
- `key_file` is a path relative to the config file's directory; in Settings it takes the key itself, stored encrypted. The key is read for each call and is never logged, audited or returned by the API.
- `hosted = true` means someone else runs the provider: its input is always redacted and carries no free-text evidence. Set `hosted = false` only for a provider you run.
- `redact = false` sends real names to a provider that is not hosted. It is refused together with `hosted = true`.
- `allow_private` and `allow_http` are as for destination profiles; see [Outbound rules](notifications.md#outbound-rules). Calls follow no redirects and wait at most 10 seconds to connect and 60 for the answer.
- An unknown field, or a profile that does not validate, makes the profile unavailable; the worker log names the field.
- `ai_daily_calls`: calls each client may make per UTC day. Past it a call is refused with `AI budget reached`.
- `[replies]`: decoy replies by a self-hosted model (`mode = "auto"` or `"off"`, `provider`, `daily_calls`). A profile with `hosted = true` is refused for them. See [Decoy replies](llm-replies.md).
- Incident summaries are generated by their own process, `deceptionfield --config manager.toml ai-worker` (the Compose `ai` profile). It idles when no provider is set, and it must be able to reach the provider.

### Research capture and payload fetching

```toml
[capture]
default = "research"     # or "standard"; a sensor's own setting wins
# pcap_dir = "/captures"   # opt-in packet captures, kept encrypted
# pcap_retention_days = 14
# payload_kb = 256        # the most payload a capture transcript shows
[research]
retention_days = 30      # cleartext passwords, sessions and payload files are removed after this
[fetch]
enabled = true           # queue the URLs research sessions asked for
egress = "tor"           # "tor", "socks5://host:port", or "direct" with allow_direct = true
# tor = "tor:9050"       # the bundled Tor client's SOCKS address
# samples_dir = "/samples"
# urlhaus_key_file = "urlhaus.key"
# virustotal_key_file = "virustotal.key"
```

See [Research capture](research.md), [Payload fetching](payload-fetching.md) and [Packet capture](packet-capture.md). The fetch worker is `deceptionfield --config manager.toml fetch-worker` (the Compose `fetch` profile, with its `tor` service). `egress = "direct"` without `allow_direct = true` stops the manager at start.

### Source enrichment

```toml
[enrich]
enabled = true           # profile every source address from open data
geo = "city"             # DB-IP Lite City (about 60 MB a month), or "country" (about 5 MB)
# feeds = ["feodo", "tor-exit", "blocklist-de", "cins", "et-compromised"]   # the default; add "spamhaus-drop"
#                                                                          # and "spamhaus-drop-v6" after reading their terms
ptr = "tor"              # reverse DNS through the fetch profile's Tor; "off" for none
# data_dir = "/enrich"
```

See [Source enrichment](enrichment.md). The enrich worker is `deceptionfield --config manager.toml enrich-worker` (the Compose `enrich-worker` service, on by default). An unknown feed id stops the worker at start.

## Canary tokens

Two environment variables of the manager (passed through by the Compose file from `$DF_HOME/.env`) set up [canary tokens](canaries.md):

- `DF_CANARY_DNS_ZONE`: the zone delegated to the `canary-dns` responder, such as `canary.example.com`. It is lower-cased and a trailing dot dropped; it must be a hostname of at most 226 characters, or the manager does not start. Unset or blank, DNS tokens cannot be created (the console says so and the API answers 422). `canary-dns` needs the same value.
- `DF_CANARY_BASE_URL`: the base of URL tokens, such as `https://cdn-assets.example.com`. Unset, tokens use `public_url`, else the address the console was opened on. The host must reach the manager, and its host name must be listed in `hosts`.

The responder's own settings (`DF_CANARY_DNS_BIND`, `DF_CANARY_DNS_NS`, `DF_CANARY_DNS_HOSTMASTER`, `DF_CANARY_DNS_NS_ADDRESS`, `DF_CANARY_DNS_PUBLISH`) and delegating the zone are in [Canary tokens](canaries.md#settings).

## Sensor

```toml
manager = "http://manager:18720"
bind = "0.0.0.0"
credential_file = "sensor.key"
spool = "events.sqlite3"
max_events = 20000
```

This is the `sensor/sensor.toml` that `init` writes, plus the optional `max_events`. Outside the Compose stack, point `manager` at your manager's address. The files in the install directory belong to uid 10001 with mode 0600; see [editing files under the install directory](install.md#files-and-permissions).

The sensor keeps events in a local SQLite spool and retries until the manager accepts them. For an SSH decoy add `cowrie_host = "cowrie"` and `cowrie_port = 2222`, and `cowrie_log = "/cowrie-log/cowrie.json"` to read the sign-ins and sessions Cowrie logged (see [Research capture](research.md#ssh-cowrie)). An optional `[renderer]` section (loopback HTTP `url`, `deadline_ms`, `cost_ceiling = 0`) lets a placement with `render: true` ask a local service for response text. The application holds no model credentials.

## Workspace file

A YAML file defines a site's sensor, listeners, assets and placements. See `examples/workspace.yaml` and `examples/multiprotocol.yaml`.

```sh
deceptionfield --config manager.toml validate workspace.yaml
deceptionfield --config manager.toml plan workspace.yaml
deceptionfield --config manager.toml apply workspace.yaml
```

Listeners support `http`, `https` (see [A web decoy over HTTPS](protocol-decoys.md#a-web-decoy-over-https)), `tcp`, `ssh` and the [protocol decoys](protocol-decoys.md). `compare-scenarios` and `test-exceptions` preview changes without applying them.

## First-run setup

On an install with no MSSP admin, print a one-time code and use it to create one through the [setup API](api.md#first-run-setup).

```sh
deceptionfield --config manager.toml setup-code
```

The code is printed once, expires after 24 hours and replaces any earlier code. Only its SHA-256 digest is stored. The command refuses once an MSSP admin exists or setup is complete. The installer runs `setup --first-run`, which creates no user, and prints a code at the end. The plain `setup` command makes the `operator` user an MSSP admin instead, so installs seeded that way need no code. `GET /api/v1/setup` still reports them as incomplete until an MSSP admin calls `POST /api/v1/setup/complete`.

## Users, sensors and limits

| Task | Command |
|---|---|
| Create a user | `user USERNAME SITE ROLE` (roles: viewer, analyst, engineer, operator); password from `DF_NEW_PASSWORD` or a prompt |
| Enroll a sensor | `enroll NAME SITE --group GROUP --out FILE` |
| Rotate or revoke a key | `rotate NAME --out FILE`, `revoke NAME` |
| Roll out a manifest to a group | `stage GROUP MANIFEST` |
| Make an enrolment token for agents | `enroll-token CLIENT SITE --out FILE [--fleet N] [--days D] [--starts-with plan\|nothing\|FILE] [--group G]` |
| Site observation ceiling | `quota SITE MAX_OBSERVATIONS`; a full site [forgets the least important first](architecture.md#how-much-is-kept) |
| Serve the public paths without the console, or the reverse | `manager --only public`, `manager --only console`: see [Reachability](reachability.md#the-public-paths-without-the-console) |
| Bring country data to a manager without internet | `enrich fetch FOLDER` where there is internet (no `--config`), `enrich load FOLDER` on the manager: see [Without internet](enrichment.md#without-internet) |
| Keep a site's hits for a number of days | `site keep SITE DAYS` (`all`: until it is full) |
| Preview or run retention | `retention SITE DAYS [--execute]` |

Roles: viewers read; analysts and operators dispose findings; engineers change placements and exceptions; operators also apply, reset, enroll and replay.

## Backup

The `backup` service takes a daily backup of the database and of `manager/` (configuration and secrets) into `DF_HOME/backups`, keeps 14 and takes one on demand. See [Backups](backups.md). The manual steps below remain for a one-off copy or an install without the service.

With the ingress, sensor and worker stopped and PostgreSQL running:

```sh
umask 077
docker compose --project-directory "$HOME/deceptionfield" exec -T postgres pg_dump -U df -Fc deceptionfield > manager.dump
```

Archive the state directories as root, because they belong to uid 10001 (mode 0700/0600):

```sh
DF_HOME=$HOME/deceptionfield
IMAGE=ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix
docker run --rm --user 0 --entrypoint sh -v "$DF_HOME:/data:ro" -v "$PWD:/backup" "$IMAGE" \
  -c 'umask 077 && tar -czf /backup/service-state.tar.gz -C /data manager sensor out && chown "$1" /backup/service-state.tar.gz' _ "$(id -u):$(id -g)"
```

Or run `sudo tar -czf service-state.tar.gz -C "$DF_HOME" manager sensor out`.

Restore the dump into a new empty database with `pg_restore --exit-on-error`, and restore the spool, sensor key and manager key together. Test a restore before you need it.
