# API

deceptionfield serves a versioned REST API under `/api/v1/`. The OpenAPI schema is at `/api/v1/openapi.json` and interactive docs are at `/api/v1/docs`; both need a console login. Examples below use `https://df.example.com` and a placeholder token.

## Authentication

There are two forms.

- **Session**: the browser login, password and second factor (see [Signing in](sign-in.md)). Unsafe methods (POST, PUT, PATCH, DELETE) must carry the CSRF token. A session that has given its password but not yet its second factor gets 401 `{"detail": "A second factor is required", "code": "mfa_required"}` on every route.
- **Bearer token**: `Authorization: Bearer dft_XXXXXXXX...`. CSRF does not apply.

A **feed token** (made in Settings, Threat intel) is a bearer token that opens only the [pull-only feeds](#pull-only-feeds); there it may also be sent as the password of HTTP Basic, with any user name, for a firewall that can send nothing else.

Tokens are shown once, when created. Only a SHA-256 digest is stored, so a lost token cannot be recovered; revoke it and make another. Expiry is 1 to 365 days, or never.

- Creating a token (`POST /api/v1/me/tokens`) and revoking one (`DELETE /api/v1/me/tokens/{token_id}`) need a browser session, and creating one a second factor given in the last 15 minutes (403 `step_up_required` otherwise). A token cannot create or delete tokens.
- On routes that accept bearer tokens, an invalid, revoked or expired Bearer token always gets 401, even if a session cookie is also sent. `POST` and `DELETE` on `/me/tokens` are session-only.
- A token stops working when its user is deactivated or loses every grant.
- Token issue and revoke are written to the audit log.

```sh
# In a browser session. $CSRF is the value of the csrftoken cookie set at login;
# cookies.txt holds the session cookies:
curl -s -X POST https://df.example.com/api/v1/me/tokens \
  -H 'Content-Type: application/json' -H "X-CSRFToken: $CSRF" -b cookies.txt \
  -d '{"name": "siem-export", "expires_days": 90}'
# {"id": 3, "token": "dft_XXXXXXXX..."}

curl -s https://df.example.com/api/v1/me -H 'Authorization: Bearer dft_XXXXXXXX...'
```

Omit `expires_days` for a token that never expires.

The same tokens open the [MCP server](mcp.md) at `POST /mcp`, which gives AI clients a set of tools with the roles and scope described here. It is not part of `/api/v1/` and accepts a bearer token only.

## Access and errors

What you can reach comes from your grants; see [architecture](architecture.md#tenancy-and-roles). The status codes:

| Code | Meaning |
|---|---|
| 401 | Not authenticated |
| 403 | You can see the object but your role is too weak |
| 404 | You cannot see it, or it does not exist. A missing grant is never 403, so existence does not leak |
| 400 | A business rule refused the request, or the cursor is bad |
| 409 | A review conflict |
| 422 | The request body or parameters failed schema validation |

Every error body is `{"detail": "<message>"}`. That includes a path under `/api/v1/` that matches no route (404 `Not found`) and an unexpected server fault (500 `Server error`; the cause is in the server log, not the response).

## Pagination

List routes for findings and audit events take `cursor` (opaque; pass back `next_cursor`) and `limit` (default 50, 1 to 100). The response is `{"items": [...], "next_cursor": "..."}`; `next_cursor` is `null` on the last page. A cursor that was not issued by the API is a 400: cursors are signed with the manager's secret, so one stops working if that secret changes. Other list routes return a plain array.

Filters that name a client or site you cannot see return an empty list, not an error.

## Routes

Paths are relative to `https://df.example.com`.

### Me

| Route | Notes |
|---|---|
| `GET /api/v1/me` | Your username, org role, effective roles per client and site, and `portal` (true when every grant you hold is `client_viewer`: the read-only client portal). `version` is what the install runs (null for a portal user), `update` a newer release (MSSP admin only, else null), `approvals` how many requests of other admins wait for you (null unless you are an MSSP admin and [a second one has to approve](approvals.md)), and `preferences` as below |
| `GET /api/v1/me/preferences` | How you see the console: `{timezone, clock, times, start, hide_update}`. `timezone` empty: the browser's; `clock` `auto`, `12` or `24`; `times` `relative` or `exact`; `start` `clients`, `incidents`, `sources` or `operations`; `hide_update` the version whose notice you put away |
| `PATCH /api/v1/me/preferences` | Session only. Any of the same fields; the others stay. 400 with the reason for a value that is not one |
| `GET /api/v1/me/sessions` | Session only. Where you are signed in, this session first: `[{id, current, complete, agent, address, since, seen}]`. `complete` is false until the second factor is given; `agent` and `address` are empty for a session from before 0.2.4; `seen` is to about ten minutes |
| `DELETE /api/v1/me/sessions/{session_id}` | Session only. Signs out one of your other sessions: 204. 404 for this one, or one that is not yours. Audited (`user.session.end`) |
| `POST /api/v1/me/sessions/end-others` | Session only. Signs out everywhere but here: `{ended}`. API tokens stay. Audited |
| `GET /api/v1/me/tokens` | Your tokens: id, name, created, last_used, expires, revoked |
| `POST /api/v1/me/tokens` | Session only, with a second factor under 15 minutes old (403 `step_up_required`). Body `{name, expires_days?}`. Returns `{id, token}` once |
| `DELETE /api/v1/me/tokens/{token_id}` | Session only. Revokes your own token; repeating it is a no-op |
| `GET /api/v1/me/mfa` | Your second factors (id, kind `totp` or `passkey`, name, created, last_used), recovery codes left, and how this session gave its factor (`sso` for single sign-on). See [Second factor](sign-in.md#second-factor) |
| `POST /api/v1/me/mfa/app` | Session only, with a second factor under 15 minutes old (403 `step_up_required`) unless you have none yet; so for the next five routes, and always for new recovery codes. Begins an authenticator app: `{secret, uri, qr}` (an otpauth URI and its QR code as an SVG data URI), held in the session for 15 minutes |
| `POST /api/v1/me/mfa/app/confirm` | Session only. Body `{code, name?}`: the app's current code adds it. 400 when it does not match. Audited (`mfa.add`) |
| `POST /api/v1/me/mfa/passkey/options` | Session only. The options for `navigator.credentials.create()` (base64url), for 5 minutes |
| `POST /api/v1/me/mfa/passkey` | Session only. Body `{credential, name?}`: the browser's answer, verified (origin, relying party, challenge). Audited |
| `DELETE /api/v1/me/mfa/{factor_id}` | Session only. Removes one of your factors; 400 for your last one. Audited (`mfa.remove`) |
| `POST /api/v1/me/mfa/recovery-codes` | Session only. Ten new recovery codes, returned once; the old ones stop working. Audited |
| `POST /api/v1/me/password` | Session only, with a second factor under 15 minutes old (403 `step_up_required`). Body `{current, new}`. Changes your own password and ends your other sessions: 204. 400 with the reason for a wrong current password or one that will not do, 429 while the address is locked out. Audited (`user.password`) |
| `POST /api/v1/me/mfa/step-up/options` | Session only. The options for `navigator.credentials.get()`, to confirm a step-up with a passkey |
| `POST /api/v1/me/mfa/step-up` | Session only. Body `{code}` (an authenticator app or recovery code) or `{credential}` (a passkey's answer): install settings can change for the next 15 minutes; answers `{until}`. 400 for a wrong code (counted toward the lockout) or a single sign-on session. Audited (`mfa.step-up`). See [What needs a recent second factor](sign-in.md#what-needs-a-recent-second-factor) |
| `GET /api/v1/users` | MSSP admin (404 otherwise). Everyone with a role: username, organization role, clients, number of second factors and passkeys, last sign-in, active |
| `POST /api/v1/users/{username}/mfa/reset` | MSSP admin, session only. Clears that person's factors and recovery codes and ends their sessions; their next sign-in enrols a new one. Needs a recent second factor, and for an MSSP admin, active or not, a [second admin](approvals.md) while that is on. 400 for your own account. Audited (`mfa.reset`) |
| `POST /api/v1/users/{username}/deactivate` | MSSP admin, session only. 204. Turns the account off: it cannot sign in, its sessions end and its API tokens stop working. Its roles stay. For an MSSP admin it needs a recent second factor, and a [second admin](approvals.md) while that is on. 400 for your own account. Audited (`user.deactivate`) when it changes anything |
| `POST /api/v1/users/{username}/activate` | MSSP admin, session only. 204. Turns a deactivated account back on, with the roles it had; for an MSSP admin as above. 400 for your own account. Audited (`user.activate`) when it changes anything |

### First-run setup

| Route | Notes |
|---|---|
| `GET /api/v1/setup` | No authentication. `{complete, admin_created}`: `admin_created` is true once an MSSP admin exists |
| `POST /api/v1/setup/admin/app` | No authentication. Body `{username}`. Begins the first administrator's authenticator app: `{secret, uri, qr}`, held in this browser's session. 404 once an administrator exists or setup is complete |
| `POST /api/v1/setup/admin` | No authentication or CSRF token: the setup code is the secret. Body `{code, username, password, mfa_code}`; username 1 to 150 letters, digits and `.@+-_`, password 12 to 128, no control characters; `mfa_code` from the app begun above (400 `The authenticator app code does not match` before anything is created). Creates the first MSSP admin with that app as its second factor, logs the session in and returns 201 `{username, codes}` (ten recovery codes, shown once) |
| `POST /api/v1/setup/complete` | MSSP admin. Closes setup and returns `{complete, admin_created}` |

The code comes from `deceptionfield setup-code`; see [first-run setup](configuration.md#first-run-setup). It works once, for 24 hours, and only while there is no MSSP admin. Every refused code is the same 400 `Setup code is not valid`. With a valid code, the username follows the [invitation rules](#invitations): a name that is not available or uses other characters is a 400 that says so, and the code stays usable. Both `POST` routes return 404 once setup is complete.

### Organization

| Route | Notes |
|---|---|
| `GET /api/v1/org` | MSSP admin (403 for an analyst, 404 for a client's user). `{name, mode, branding, alert_channel, ai_provider, ai_providers, sso_configured, setup_complete}`. `ai_provider` is `none` or the name of an AI profile (Settings, AI, or `manager.toml`); `ai_providers` lists the profiles it may be set to as `{name, type, hosted}` (see [AI](#ai)). `alert_channel` is `null` or `{type, target_hint}` |
| `PATCH /api/v1/org` | MSSP admin (403 for an analyst, 404 for a client's user). Any of `name`, `mode`, `branding`, `alert_channel`, `ai_provider`; an omitted field is unchanged, and so is a null one except `alert_channel`: an explicit `"alert_channel": null` clears the channel (audited as `org.alert_channel.clear`, without the target; nothing set is a no-op) |
| `GET /api/v1/branding` | No authentication. `{display_name, primary, accent, logo}`, each `null` until set |

- `branding` replaces the whole object, so send every key you want to keep. Keys: `display_name` (at most 80 characters), `primary` and `accent` (`#rrggbb`), `domain` (a hostname, at most 253), `logo` (`data:image/png;base64,...`, a real PNG of at most 100 KiB).
- `alert_channel` is `{type, target}`. `type` is `email`, `slack`, `teams` or `webhook`; `target` is at most 500 characters and is one email address for `email`, otherwise an `https://` URL. The target is never returned: `target_hint` is only the email domain or the URL host. Nothing is delivered to it: alerts go to [destinations](#destinations-routing-and-the-delivery-log), and the setup wizard no longer sets it (it clears a stored one once it has made a destination). Kept for existing installs.
- `ai_provider` is `none` (the default) or one of `ai_providers`; any other name is a 400.
- `mode` cannot change to `single` while more than one client besides `default` is live.

### Clients

You see the clients your grants reach. Archived clients are hidden; an MSSP admin can list them with `?archived=true` and restore them.

Client and site slugs follow the manifest name rule: 1 to 50 characters, lowercase letters, digits and hyphens, starting with a letter. A slug that breaks the rule fails with 422.

| Route | Notes |
|---|---|
| `GET /api/v1/clients` | Slug, name, archived, site count, open findings, `open_incidents` (incidents not resolved: open or acknowledged), `coverage` (0 to 100: the percent of the surfaces decoys can cover today, `network`, `endpoint` and `tokens`, that are protected now, as in [Monitoring](#monitoring); `null` until the client has a saved profile). `archived=true` (MSSP admin, otherwise 403) lists only archived clients |
| `POST /api/v1/clients` | MSSP admin. Body `{slug, name, profile?}`; `profile` as in [Profile and decoy plan](#profile-and-decoy-plan). 201 |
| `GET /api/v1/clients/{slug}` | One client |
| `GET /api/v1/clients/{slug}/checklist` | Client admin or organization administrator (404 otherwise, as for the client). What is left to set up: `items` (`[{id, label, done, link}]` for `plan`, `sensor`, `token`, `alerts` and `reachability`; `link` is the console page that finishes it) and `done` |
| `GET /api/v1/clients/{slug}/agent-updates` | Any role on the client. `{on, everywhere, bundled}`: this client's switch, the `agents.auto_update` setting, and the agent version this manager offers (`null` in a development build). See [Automatic updates](agent.md#automatic-updates) |
| `PUT /api/v1/clients/{slug}/agent-updates` | Client admin or MSSP admin. Body `{on}`: pause (`false`) or resume automatic agent updates for this client. Audited as `client.agent_updates.pause` or `.resume`; setting the value it already has changes nothing |
| `GET /api/v1/clients/{slug}/health-history` | Any role on the client. Its health changes, newest first: `[{kind, subject, site, state, previous, text, at, notified, bad}]`, at most 500. `days` (1 to 90, default 7; 422 outside it); `subject` narrows it to one sensor with its decoys, or one destination (`scope:name`). See [Health history](monitoring.md#health-history) |
| `PUT /api/v1/clients/{slug}/ai` | Client admin or MSSP admin. Body `{state}`, `on` or `off`: the client's AI opt-in (see [AI](#ai)). Returns `{state}`. Audited as `client.ai.enable` or `client.ai.disable`; setting the state it already has changes nothing |
| `POST /api/v1/clients/{slug}/archive` | MSSP admin |
| `POST /api/v1/clients/{slug}/unarchive` | MSSP admin. 400 if the client is not archived, or in single mode when it would leave two live clients besides `default`. Others get 403 for a client they can see, otherwise 404 |
| `GET /api/v1/clients/{slug}/sites` | Sites of the client, each with `retained`, `quota`, `percent`, `state` (`ok`, `filling` from 80 percent, `full` while it forgets), `keep_days` and `forgotten` (hits it dropped in the last seven days for want of room) |
| `PUT /api/v1/clients/{slug}/sites/{name}/keep` | MSSP admin. Body `{keep_days}`: 1 to 3650, or `null` to keep hits until the site is full. See [How much is kept](architecture.md#how-much-is-kept) |
| `POST /api/v1/clients/{slug}/sites` | Client admin or MSSP admin. Body `{slug}` (the site name). 201 |
| `GET /api/v1/clients/{slug}/members` | Client admin or MSSP admin |
| `DELETE /api/v1/clients/{slug}/members/{username}` | Client admin or MSSP admin. 204. An unknown user and a non-member are the same 404 |

Adding a client in single mode is a 400; run `deceptionfield org mode mssp` first.

### Profile and decoy plan

| Route | Notes |
|---|---|
| `GET /api/v1/clients/{slug}/profile` | Any role on the client. The stored profile `{industry, size, environment}`, or `null` while none is saved |
| `PUT /api/v1/clients/{slug}/profile` | Client admin or MSSP admin. Body `{industry, size, environment}`, all required; replaces the stored profile and returns it |
| `GET /api/v1/clients/{slug}/plan` | Any role on the client. `{items, coverage, saved}`. Without an admin role, the `text` of an AI-agent tripwire's [decoy file](ai-agent-tripwires.md#placing-a-lure-as-a-decoy-file) (an item whose `id` starts with `ai-`) is empty |
| `PUT /api/v1/clients/{slug}/plan` | Client admin or MSSP admin. Body `{items}`; replaces the saved plan and returns the same shape as `GET` |
| `GET /api/v1/clients/{slug}/plan/agents` | Client admin or MSSP admin. What the plan would change on each agent and Docker sensor that already runs; changes nothing. `{plan, saved, sensors: [{sensor, site, group, generation, agent, starts, add, change, remove, keep, cannot}]}`: `plan` is a digest of the plan, `add`, `remove` and `keep` hold `{id, title, where}`, `change` adds `differs: [{name, before, after}]` (both empty for the text of bait that is different on every host), `cannot` adds `why`. `remove` came from an earlier plan; `keep` is the sensor's own and stays. `starts` is true for one that serves nothing yet |
| `POST /api/v1/clients/{slug}/plan/agents` | Client admin or MSSP admin. Body `{plan, sensors: [{sensor, generation}]}` as the GET answered, 1 to 50 a call: applies the plan to these. `{applied: [sensor], left: [{sensor, why}]}`: one that changed since is left. 409 when the plan changed since. Audited per sensor (`client.plan.apply`, item ids only) |
| `POST /api/v1/clients/{slug}/breadcrumbs` | Client admin or MSSP admin. Body `{kind, target, port?, user?, location?, via?, sensors?, groups?, accounts?}`: `sensors` and `groups` are the agents it goes on (every one without them), `accounts` is `{only: [...]}` or `{skip: [...]}` for an edit in users' profiles; `kind` is `filezilla`, `mysql`, `smb`, `git` or `redis`; `target` the host name or IPv4 address of the decoy it leads to; `port` and `user` default to the kind's own; `location` is `documents` (default) or `shared`. Adds a [breadcrumb](breadcrumbs.md) to the plan (audited as `client.plan`) and places it on the client's agents, each copy with its own password. 201 `{item, placed}`: the plan item (its text holds `@@BREADCRUMB_PASSWORD@@` where each copy's password goes) and the agents that got it now. 422 for a target, port or user that is not one, or a file of that name already planned |
| `PUT /api/v1/clients/{slug}/plan/items/{item_id}/agents` | Client admin or MSSP admin. Body `{sensors?, groups?, accounts?}`: changes which agents an endpoint item goes on and, for a profile edit, whose profiles; with neither `sensors` nor `groups`, every agent. 200 `{item, placed, withdrawn}`: only agents whose files change are touched. 404 for no such item, 422 for a name that is no live agent of the client |
| `DELETE /api/v1/clients/{slug}/breadcrumbs/{item_id}` | Client admin or MSSP admin. 204. Takes the breadcrumb out of the plan and off every agent that has it. 404 for no such breadcrumb |
| `POST /api/v1/clients/{slug}/plan/recommend` | Client admin or MSSP admin. No body. `{source, items}`: the plan's items (the saved plan, else the template) as `{id, reason}` in the plan's own order, each with a fixed one-line reason. `source` is always `template`: the manager answers this route and calls no AI provider, whatever the organization's provider and the client's opt-in. Nothing is stored |

- `industry` is `healthcare`, `finance`, `legal`, `manufacturing`, `education`, `technology` or `other`. `size` is `1-10`, `11-50`, `51-250` or `251+`. `environment` is a list without repeats of `windows-ad`, `m365`, `google-workspace`, `aws`, `azure`, `gcp`, `rmm` and `ai-tools`.
- A plan has 1 to 20 items with unique ids and paths, and at most 100,000 characters as JSON (so that it fits in a manifest). Each network item is `{id, title, surface, path, text, audience}` (`surface` is `network`; items saved before surfaces existed are served with it); a decoy file is `{id, title, surface: "endpoint", filename, location, text, audience}` with no `path` (`location` is `documents` or `shared`; filenames are unique per location, ignoring case; see [Endpoint mode](agent.md#endpoint-mode-decoy-files)). For a network item: `id` follows the manifest name rule, `title` is 1 to 120 characters, `path` is a placement path (`/` then up to 96 letters, digits, `/`, `.`, `_` or `-`, with no `.` or `..` segment and no `//`, so `/.env` and `/finance/payroll.csv` are fine), `text` is 1 to 8192 characters, `audience` is `restricted` or `public`.
- Until a plan is saved, `items` is a template for the industry and `saved` is `false`. Template text reads like an internal document and holds no real data or working secrets. A saved plan does not change when the profile does.
- `coverage` is a list of `{surface, status}` from the environment. `network` and `endpoint` are `available`; where the environment calls for them, `identity`, `cloud` and `ai` are `planned`.
- Saving a plan does not deploy anything.

### Deployment and trip test

| Route | Notes |
|---|---|
| `POST /api/v1/clients/{slug}/deployment` | Client admin or MSSP admin. Body `{site, replace?}`. 201 `{site, sensor, files, command, try_path}`. `site` names an existing site of the client, or a new one is made as `<client>-<site>`, its client part shortened with a stable digest when that would pass 50 characters; the answer's `site` is the name used |
| `POST /api/v1/clients/{slug}/enrollment-tokens` | Client admin or MSSP admin. Body `{site, kind?, max_uses?, days?, rmm?, start?, manifest?, group?}`: `start` is `plan` (default), `nothing` or `manifest` (then `manifest` is YAML, checked now; its site and sensor are filled in), `group` the group its agents join (default `agent`); `site` named as for the deployment above. 201 `{token, site, expires, kind, max_uses, install, install_unavailable, rmm}`. The token is shown once; an agent redeems it at `POST /wire/enroll/`. `kind` is `single` (default: one use, one day; `max_uses` and `days` are refused with 400) or `fleet` (`max_uses` 1 to 1000, default 100; `days` 1 to 30, default 7; 422 outside those). `install` is `{linux, macos, windows}` (ready-to-run commands that pin the agent checksums), or null with the reason in `install_unavailable` when the manager has no agent binaries. `windows` is tagged by `state`: `{state: "ready", command, script}` (the one-liner for cmd.exe and the same script, readable) or, when long URLs would push the one-liner past cmd.exe's line limit, `{state: "script_only", script, reason}`. `rmm` is `{rmm, os}` for a fleet token only (see [Deploy with an RMM](rmm.md)); the answer's `rmm` is then `{rmm, os, filename, script, token_source, variable, steps}`: `token_source` is `variable` or `embedded`, and `variable` names where to set the token in the RMM (null when embedded only). An `rmm` with a single token, a pair outside the matrix, missing agent binaries or an unusable URL is a 422, and no token is issued |
| `GET /api/v1/clients/{slug}/enrollment-tokens` | Client admin or MSSP admin. Rows `{id, site, created, expires, used, sensor, kind, uses, max_uses, state, start, group}`, newest first; `used` is the first use and `sensor` is set for single tokens only. `state` is `unused`, `used`, `active`, `exhausted`, `expired` or `revoked`. Never the token itself |
| `DELETE /api/v1/clients/{slug}/enrollment-tokens/{token_id}` | Client admin or MSSP admin. 204. Only an unused or active token can be revoked (422 otherwise); a revoked token is refused at `/wire/enroll/`, and agents already enrolled with it keep their credentials. An unknown or foreign id is a 404 |
| `GET /agent/download/{name}` | Unauthenticated, GET and HEAD. The five agent binaries and `SHA256SUMS` by fixed name (404 otherwise), `Cache-Control: no-store`. Not under `/api/v1` |
| `GET /api/v1/clients/{slug}/trip-test` | Any role on the client. Query `since` (required). `{status, sensor, observed, finding_id}` |

- A deployment creates the site `<client>-<site>` if the client does not have it, enrolls the sensor `<client>-<site>-net` and applies the current plan to it: one HTTP listener on port 18721. The sensor name is at most 50 characters. A site or sensor name in use elsewhere is a 400.
- `files` holds `sensor.toml` and `sensor.key`. The key is returned only here. Save both files in a directory named `sensor` and run `command` from its parent on the sensor host. Then request `try_path` on port 18721.
- The sensor connects to the public address (`public_url`, [Settings](#settings), Reachability), or else to the address this request was made on. A remote sensor must be able to reach it.
- Repeating a deployment is a 400. With `replace: true` it issues a new key and returns the kit again. The old key stops working at once, and the applied decoys stay as they are, even if the plan has changed since. Overwrite `sensor.key` on the host with the new one and keep it owned by uid 10001 with mode 0600; without `sudo`, write it through a root container (`docker run --rm -i --user 0 --entrypoint sh -v "$PWD/sensor:/s" IMAGE -c 'cat > /s/sensor.key && chown 10001:10001 /s/sensor.key && chmod 600 /s/sensor.key' < new.key`, with `IMAGE` the image named in `command`); do not run `command` again, because the running sensor re-reads the file. A sensor that is retired or has nothing applied is refused (400), with or without `replace`.
- `since` is a date and time with a time zone (422 without one). The trip test is `waiting`, with null fields, until a sensor of the client delivers an observation received at or after `since`; then it is `passed` and names the earliest. `finding_id` is null if that observation raised no finding.

### Canary tokens

A canary token is a URL or a hostname planted where no agent can go: a wiki page, a password manager entry, a config file. A token can also be a honey credential or a honey account, found in a provider's log: see [Cloud tripwires](cloud-tripwires.md) and [Identity tripwires](identity-tripwires.md). Or it is a lure for AI agents that the canary listener serves itself: see [AI-agent tripwires](ai-agent-tripwires.md). Every route needs a client admin or MSSP admin; a client you cannot see is a 404, and a client you can see without an admin role is a 403.

| Route | Notes |
|---|---|
| `POST /api/v1/clients/{slug}/canaries` | Body `{site, kind, label, response?, match?, secret?, tenant?, form?}`. 201 with the token. `site` is one of the client's sites. `kind` is `url`, `dns`, a log kind (`aws_key`, `azure_app`, `gcp_key`, `entra_user`, `ad_user`) an AI-agent kind (`mcp_server`, `llm_key`, `ai_doc`, `agent_card`) or a file token (`word_doc`, `excel_doc`, `pdf_doc`, `web_clone`, `qr_code`, `win_folder`, `sens_cmd`, `wireguard`, `sql_dump`, `kubeconfig`, `email`; those that call home through DNS, and `email`, need the zone) or `web_trap`. A file token takes no `match`, `secret`, `tenant` or `form`. An AI-agent kind takes no `match`, `secret` or `tenant`; `ai_doc` needs `form` (`runbook`, `skill` or `hidden`) and no other kind takes one; anything else is a 422. A log kind needs `match`, the identifier its hits are found by (see below), may carry `secret`, the bait secret to plant (required for `aws_key`, at most 8192 characters), and for `azure_app` a `tenant` id; a URL or DNS token takes none of the three. A `match` of the wrong shape, or one that is already a token's, is a 422. `label` is your note on where it is planted, 1 to 80 characters after trimming. `response` is for URL tokens only: `gif` (default, a 1x1 transparent image) or `notfound` (a plain 404). Another client's site, a blank label, a `response` on a DNS token and a DNS token while no zone is set are 422, and nothing is created |
| `GET /api/v1/clients/{slug}/canaries` | `{dns_zone, items}`: the zone DNS tokens use (null when `DF_CANARY_DNS_ZONE` is unset, and DNS tokens cannot be made), and the client's tokens, newest first |
| `GET /api/v1/clients/{slug}/connectors` | The client's [cloud connectors](cloud-tripwires.md#connector-settings-and-states), by name: `[{name, type, state, reason, checked}]`. `type` is `aws`, `azure` or `gcp`; `state` is `new`, `ok`, `failing` or `disabled`; `reason` is one of eight fixed sentences while `failing` and `""` otherwise; `checked` is when the last poll began or ended (null before the first). Never a credential, a config value or the cursor. Unlike the other routes here it is also open to MSSP analysts; a client viewer gets a 403. Connectors are made in the manager config, not here, and polled by `cloud-worker` |
| `POST /api/v1/canaries/{token_id}/disable` | 200 with the token. Only an active token can be disabled (422 otherwise). An unknown id is a 404. An AI-agent tripwire's decoy file is taken out of the saved plan (audited as `client.plan`) and out of the agents' manifests; enabling does not put it back |
| `POST /api/v1/canaries/{token_id}/enable` | 200 with the token. Only a disabled token can be enabled (422 otherwise). An unknown id is a 404 |
| `POST /api/v1/canaries/{token_id}/decoy-file` | Body `{sensors?, groups?, location?}`, optional; `location` is `documents` or `shared`. Adds the key file of an AWS, Azure or Google Cloud honey credential whose secret was given, or an AI-agent tripwire's lure, to the client's [decoy plan](#profile-and-decoy-plan) as an endpoint decoy file and saves the plan (audited as `client.plan`). 201 with the plan item `{id, title, surface: "endpoint", filename, location, text, audience}`: `prod.env` for `llm_key`, `mcp.json` for `mcp_server`, a runbook or `SKILL.md` for an `ai_doc` of that form; `text` is the token's lure text. 422 for any other token (a hidden paragraph and an agent card are not files), a disabled one, a plan that already has the item or a file of that name in that location, a full plan, and while neither `DF_CANARY_BASE_URL` nor `public_url` is set. Agents that have already placed the plan's files get this one added to their manifest |
| `GET /api/v1/canaries/{token_id}/kit` | `?spn=` (default `MSSQLSvc/sql-archive01:1433`). The Active Directory kit of an `ad_user` token: `{account: {filename, script}, forwarder: {filename, script}, events}`. `account` is the PowerShell that creates the honey account, `forwarder` installs the event forwarder on a domain controller and holds the token's signing key, `events` are the Security event ids it posts. Any other kind of token, or an `spn` that is not `service/host[:port]`, is a 422. Nothing is audited: it changes nothing |
| `GET /api/v1/canaries/{token_id}/file` | The file of a [file token](canaries.md#file-tokens) to plant, as an attachment: a Word document, an Excel workbook, a PDF, a script, a QR code (PNG), `desktop.ini`, a `.reg` file, a WireGuard configuration, a MySQL dump or a kubeconfig. Built on request with the token's address, never stored. 422 for an email token (it has no file) and for a token that calls home through DNS while no zone is set |

- A token is `{id, site, kind, label, response, state, trigger, match, lure, created, disabled_at, hits, last_hit, recent}`. `response` is `""` for every kind but a URL token. `state` is `active` or `disabled`; `disabled_at` is set while it is disabled.
- `trigger` is what to plant: `<base>/c/<ident>` for a URL token, where the base is `DF_CANARY_BASE_URL`, else the public address (`public_url`, [Settings](#settings), Reachability), else the address of this request; `<ident>.<zone>` for a DNS token, or null while no zone is set; null for a log kind, whose `lure` says what to plant; for an AI-agent kind the URL its lure points at (`<base>/m/<ident>`, `<base>/l/<ident>/v1`, `<base>/d/<ident>/<name>`, `<base>/a/<ident>/.well-known/agent-card.json`). The ident is not a secret: whoever sees it can trigger the token, which is the point.
- `match` is `""` for URL, DNS and AI-agent tokens. For a log kind it is the stored identifier: an AWS access key id (`AKIA...`, as given), and in lower case an Azure application (client) id, a GCP service-account email, an Entra user principal name, or an AD account as `DOMAIN\name`. One identifier belongs to one token on the whole manager.
- `lure` is `{}` for URL and DNS tokens. For a log kind it is an object of strings: the fields you gave (`access_key_id` and `secret_access_key`; `application_id`, `tenant_id`, `client_secret`; `client_email`, `key_json`; `user_principal_name`, `password`; `account`, `password`), `plant` (the text ready to copy: a credentials file, environment lines, the key file or the account), `note` (the bait label, present when the lure holds a secret), and for `ad_user` the `key` its event forwarder signs with and the `ingest_url` it posts to. For an AI-agent kind it is `url` (the same as `trigger`), `plant` (the text ready to copy: an `mcp.json`, environment lines, the document, or a registry entry naming the card), `filename` when the lure can be [placed as a decoy file](ai-agent-tripwires.md#placing-a-lure-as-a-decoy-file), and per kind `tools` (the decoy server's tool names), `api_key` with its `note`, or `form`. A lure's secret is bait and is stored and returned on purpose; neither `match` nor `lure` is ever in the audit log.
- `recent` is the five newest hits, `{at, source, folded, preview, finding, incident}`: `folded` counts later hits inside the same minute, `preview` names a link-preview service (or is empty), `finding` is the id of the finding the hit raised and `incident` the id of the incident that finding belongs to (both null when the hit raised none).
- Creating, disabling and enabling a token are audited as `canary.create`, `canary.disable` and `canary.enable`, with the token id, kind and site. The label is never in the audit log.
- The token itself is triggered outside the API: `GET` or `HEAD` on `/c/<ident>[/<anything>]` (public, no authentication) for a URL token, a DNS lookup answered by `canary-dns` for a DNS token. See [Canary tokens](canaries.md) for the answers, what a hit records and setting up the DNS zone.
- A log kind's hit raises `cloud-key-used` (`aws_key`, `azure_app`, `gcp_key`; critical), `honey-identity-signin` (`entra_user`, `ad_user`; high) or `kerberoast-lure` (`ad_user`, Windows event 4769; high). Its observation's listener is `cloud-aws`, `cloud-azure`, `cloud-gcp`, `identity-entra` or `identity-ad`, its topology `cloud-log` or `identity-log`, its outcome `key-used`, `signed-in` or `ticket-requested`, and its peer the caller address the log recorded (`0.0.0.0` when it names none). A hit's `source` in `recent` is that address.
- An AI-agent kind's hit raises `ai-tool-enumerated` (low) or `ai-decoy-tool-called` (critical) for `mcp_server`, `ai-honey-key-used` (high) for `llm_key`, `ai-canary-followed` (medium) for `ai_doc`, and `ai-agent-card-read` (low) or `ai-agent-task-sent` (high) for `agent_card`. Its observation's listener is `ai-mcp`, `ai-llm`, `ai-doc` or `ai-card`, its outcome `tools-listed`, `tool-called`, `llm-key-used`, `canary-followed`, `card-read` or `task-sent`, and its peer the socket peer. Hits of one outcome fold within the minute as URL hits do. See [AI-agent tripwires](ai-agent-tripwires.md) for the routes and what a hit keeps.
- A file token's hit raises `doc-token-opened` (high) for `word_doc`, `excel_doc` and `pdf_doc`; `canary-token-triggered` (high) for `web_clone`, `qr_code`, `win_folder`, `sens_cmd`, `wireguard` and `sql_dump`; `k8s-honey-credential-used` (critical) when a kubeconfig's bait token is used against its decoy API and `kube-api-probed` (medium) for a request without it; `email-token-received` (medium) for mail to an email token. Its observation's listener is `token-<kind>` with dashes (`token-word-doc`). A file token's `lure` is `{how, file}`: how to plant it and its file's name (an email token has no `file`; its `trigger` is the address).
- A [web app trap](web-deception.md)'s `trigger` is the URL its middleware reports to (`<base>/w/<ident>/event`, signed as `/t/` is); its `lure` is `{key, routes, cookie, cookie_value, field, ingest_url, plant, note}`, `routes` comma-separated and `plant` the `DF_WEB_TRAP_*` settings. A report raises `web-decoy-route-hit` (medium), `web-honey-cookie-tampered` (high) or `web-honey-field-filled` (low); its observation's listener is `web-trap`.
- A recorded hit of a URL or DNS token raises a finding with rule `canary-token-triggered` on the token's site, listed by [Findings](#findings) like any other. Its observation's listener is `canary-url` or `canary-dns`, its outcome `triggered`, and its attribution says the source is the socket peer (possibly a proxy) or the querying resolver.
- The handoff packet (`deceptionfield.handoff/1`, at `/findings/<id>/packet/` on the manager) has a `canary` key on every finding: `{label, kind, site, detail, folded, preview}` for a canary finding (`preview` null when the hit was not a link preview) and `null` for every other finding. `label` is null for a reader whose strongest role on the token's site is viewer, as in a [finding's evidence](#finding-evidence).

### Invitations

People join a client by invitation. There is no route that adds an existing username directly.

| Route | Notes |
|---|---|
| `POST /api/v1/clients/{slug}/invitations` | Client admin or MSSP admin. Body `{role, expires_days?}`: role `client_admin` or `client_viewer`, 1 to 30 days (default 7). 201 `{token, expires}`. A `client_admin` needs a session with a recent second factor (403 `step_up_required`, always for a token) |
| `GET /api/v1/clients/{slug}/invitations` | Client admin or MSSP admin. Each is `{id, role, expires, accepted, invited_by}`; the token is never returned. `accepted` is `null` while pending |
| `DELETE /api/v1/clients/{slug}/invitations/{invitation_id}` | Client admin or MSSP admin. 204. Revokes a pending invitation; an accepted one is a 400 (remove the member instead). An id that is not this client's is a 404 |
| `POST /api/v1/invitations/accept` | No authentication needed. Body `{token, username?, password?}`. 201 `{username}` |

- The token is shown once and only its digest is stored. It works once. Hand it over through a channel you trust: whoever holds it gets the role.
- Without a session, send `username` (at most 150 letters, digits and `.@+-_`) and `password` (12 to 128 characters) to create the account. This does not sign it in.
- With a signed-in session, the session's user gets the role and `username` and `password` are ignored. CSRF applies as on any session request. A personal token does not sign you in on this route.
- An unknown, used or expired token, a client that is archived, or an inviter who is no longer an admin of the client all give 400 "Invitation is not valid".
- "Username is not available" covers names already in use in any letter case, names listed for organization sign-in, and the reserved actor name `setup`.
- Pending invitations are deleted when their issuer stops being an admin of the client (grant removed or lowered) and when the client is archived. Restoring the role or the client does not bring them back.
- A taken username, or a signed-in user who already has a role on the client, gives 400 with its own message and leaves the invitation usable.

### Findings

Scoped to your sites. Filters: `client`, `site`, `disposition`, `severity`, `rule`. Newest first. Findings are read-only here: a finding is acknowledged, resolved or reopened only with its incident.

| Route | Notes |
|---|---|
| `GET /api/v1/findings` | Paginated: id, client, site, sensor, rule, title, severity, disposition, observed |
| `GET /api/v1/findings/{finding_id}` | Adds version, explanation, observation (an endpoint finding's observation carries `actor`: `{user, process, pid}` of the process that touched the file, or null), placement, attribution (a sentence on who acted: for a file event the local account and process the agent saw, not a network identity; otherwise "Actor unknown"), assessment, session_lineage and reviews (each move: at, actor, event, disposition, reason) |
| `GET /api/v1/findings/{finding_id}/evidence` | Any reader of the finding. What the finding was raised on, as typed facts: see [Finding evidence](#finding-evidence) |
| `GET /api/v1/findings/{finding_id}/session.cast` | Any reader of the finding. The research session as an asciinema v2 recording (`application/x-asciicast`, a download): what the decoy shell wrote and the lines typed, passwords redacted. 404 when the session has no frames. See [Session replay](session-replay.md) |
| `POST /api/v1/findings/{finding_id}/reveal-password` | MSSP admin. `{password}`: the cleartext a research sensor captured for the finding's sign-in, decrypted, and recorded in the audit log (`finding.reveal-password`, without the password). 404 when none is held: standard capture, a challenge-response protocol, or past `[research] retention_days`. See [Research capture](research.md) |
| `GET /api/v1/findings/{finding_id}/captures` | Any reader of the finding. The packet capture of the finding's event, if its agent sent one (a custom detection's finding: of the event it was raised on): `[{id, packets, size, backend, sha256, first, last, received}]`, empty when none. See [Packet capture](packet-capture.md) |
| `GET /api/v1/captures/{capture_id}` | MSSP admin (404 for anyone else). The capture as a pcapng file (`application/x-pcapng`, named `capture-<id>.pcapng`), decrypted; each download is in the audit log (`capture.download`). 404 once retention removed it |
| `GET /api/v1/captures/{capture_id}/transcript` | MSSP admin (404 for anyone else). The capture's payload: `streams` (`[{protocol, client, server}]`), `turns` (`[{stream, side: client\|server, at, data}]`, `data` base64, each TCP direction reassembled in sequence order; `at` null for bytes after a gap), `gaps`, `truncated` (cut at `[capture] payload_kb`) and `bytes`. Audited (`capture.transcript`): a cleartext protocol's payload can hold a password |
| `GET /api/v1/capture-setup/{os}` | Anyone but a portal user (404). `os` is `linux`, `macos` or `windows`: `{os, filename, script, steps}`, the packet capture setup script for that OS. It holds no secret; it checks what capture needs on the host and ends with `deceptionfield-agent capture check` (exit 0 ready, 1 not ready, 2 no agent) |
| `GET /api/v1/payloads/{sha256}` | MSSP admin (404 for anyone else). A payload the fetch worker retrieved, gzipped, as `application/octet-stream` named `<sha256>.sample.gz`; each download is in the audit log (`payload.download`). 404 once retention removed the file. See [Payload fetching](payload-fetching.md) |
| `GET /api/v1/sources` | Every source address seen at the sites you may see within `range` (`24h`, `7d` (default), `30d`, `90d`), most incidents first, then most hits: `{items: [{peer, hits, incidents, clients, first_seen, last_seen, severity, profile, spark}], more, range, bucket}`. `clients` counts only clients you may see. `spark` is hits per `bucket` (`hour` for 24h and 7d, else `day`). Filters: `client`, `country` (ISO code), `asn`, `listed` (on a blocklist or not), `category` (`tor-exit`, `hosting`, `other`, `internal`), `q` (address prefix); `offset` and `limit` (at most 100). See [Sources](sources.md) |
| `GET /api/v1/sources/{ip}` | Everything one address touched at the sites you may see: `{ip, profile, hits, first_seen, last_seen, clients: [{client, client_name, hits, incidents, severity, first_seen, last_seen}], range, bucket, timeline: [{client, points: [{t, n}]}], incidents, rules, attack, decoys: [{sensor, listener, protocol, hits}], usernames, methods, passwords, tools: [{fingerprint, tool, hits}], payloads, related: [{ip, why, hits, profile}]}`. Every figure counts all of the address's hits: `passwords` how many different passwords it tried (by keyed digest; no digest or password is returned), `decoys_touched` how many decoys, of which `decoys` are the 20 it touched most, and `usernames` the 20 it tried most. `related` are other sources at the same sites sharing a password, a client tool fingerprint, a /24 (/48 for IPv6) or an AS. 404 when none of your sites saw it |
| `GET /api/v1/insights` | The dashboard's numbers over `range` (`24h`, `7d` (default), `30d`, `90d`) at the sites you may see, or at one `client` (404 for a client you can't see): `kpis` (each `{value, previous}` against the range before: hits, incidents opened, high or critical, sources, clients with an incident, mean seconds to acknowledge and to resolve; and `unresolved` and `decoys` now), `timeline` (per bucket: hits, incidents opened and findings by severity), `top_sources`, `top_decoys`, `top_usernames`, `rules`, `tactics` and `attack` (techniques with their names, tactics and finding counts, from MITRE ATT&CK 20.1), `funnel` (incidents per kill-chain stage), `week` (hits per weekday and hour, UTC), `countries`, `sources` (public, internal, on no blocklist, new and returning) and, for organization members across all clients, `campaigns`: sources and passwords seen at two or more clients. A shared password is named only as "Password 1": never its value or digest. Cached for a minute. See [Insights](insights.md) `lookup` says whether the sources were looked up at all: `{countries, lists, error, staff}`, each of the first two `ok`, `off`, `stopped`, `no-data` or `waiting`; anything but `ok` means that the countries or the blocklist figure say nothing ([Source enrichment](enrichment.md#when-nothing-is-looked-up)). |
| `GET /api/v1/enrichment` | Organization members (404 for anyone else). What source profiles are built from: `{enabled, ptr, attribution, sources: [{name, detail, fetched, checked, error, entries}], profiles}`. See [Source enrichment](enrichment.md) |
| `GET /api/v1/detections` | Organization members (404 for anyone else). The custom detections (`items`: slug, `rule` (`custom-<slug>`), title, severity, attack, enabled, `source` (`console` or `file`), version, created_by, created, updated, `problem` (why the worker turned it off), `findings`, `last_finding`, `yaml`), the built-in rules shown as YAML for reference (`builtin`), the `fields` and `modifiers` a detection may use, and `can_edit` (the MSSP admin). See [Custom detections](detections.md) |
| `GET /api/v1/detections/{detection}` | Organization members. One detection, as in the list |
| `POST /api/v1/detections` | MSSP admin (403 for an analyst). `{yaml}`: 201 with the detection; 422 `{detail, line, problems}` for YAML that is not a valid detection, or an id in use (`problems` lists every error found, each `{message, line}`, the first being `detail`) |
| `PUT /api/v1/detections/{detection}` | MSSP admin. `{yaml}` with the same id: a new version. 409 for a detection managed in files (`deceptionfield detections sync`) |
| `PUT /api/v1/detections/{detection}/enabled` | MSSP admin. `{enabled}`: turn it on or off; on clears the strikes of a regular expression that ran out of time. Audited |
| `DELETE /api/v1/detections/{detection}` | MSSP admin. 204; the findings it raised stay. 409 for one managed in files |
| `POST /api/v1/detections/validate` | Organization members. `{yaml}`: 200 `{rule, title, severity, fields}` or 422 `{detail, line, problems}`. Stores nothing |
| `POST /api/v1/detections/test` | Organization members. `{yaml, days}` (1 to 90, default 30): a backtest over the newest 50,000 observations of the clients you may see in that window: `{scanned, matched, fired, complete, hits}` (the 50 latest it would have fired on). A threshold is replayed once per window per group. Stores nothing; stops after 20 seconds with `complete: false` |
| `GET /api/v1/packs` | Organization members (404 for anyone else). The [playbook packs](playbook-packs.md) v1.0: each with `id`, `version`, `title`, `use_case`, `summary`, `applies_to` (`rules`, `detections`, `techniques`, `cross_client`, `min_severity`), `steps` (`text`, `who`, `evidence`), `actions` (`do` and its arguments), `limit_per_hour`, and where it is on: `org` (the organization's row or null) and `clients` (each client's own row: `client`, `enabled`, `dry_run`, `settings` `{notify, webhook}`, `changed_by`, `updated`). Also the notice `destinations` a pack can send to, and `can_edit` (the MSSP admin) |
| `PUT /api/v1/packs/{pack}/enablement` | MSSP admin (403 for an analyst). `{client, enabled, dry_run, settings: {notify, webhook}}`: turn a pack on or off for the organization (`client` null) or one client; a client's own row wins. Audited. 404 for an unknown pack or client |
| `DELETE /api/v1/packs/{pack}/enablement/{client}` | MSSP admin. Remove a client's own row, so it follows the organization's again. Audited |
| `GET /api/v1/incidents/{incident_id}/packs` | Any reader of the incident. The enabled packs that apply to it: `packs` (each with `steps` and who ticked each, and `runs`: what each action did, `{kind, outcome, detail, at, dry_run}`; `outcome` is `done`, `would` (dry run), `skipped`, `limited` or `failed`), its `tags`, and `can_act` |
| `PUT /api/v1/incidents/{incident_id}/packs/{pack}/steps/{step}` | An acting role on the incident's site (403 otherwise). `{checked}`: tick or untick a step. Audited. 404 for a pack or step that does not apply |

`disposition` is the finding's state: `open`, `acknowledged` or `resolved`. `severity` is `low`, `medium`, `high` or `critical`, from the finding's rule. Any other value of either filter is a 422. A review's `event` is `acknowledge`, `resolve` or `reopen`; a resolve's `reason` is one of `benign`, `expected`, `contained`, `false-positive`, `duplicate`. Reviews written before incidents existed keep their original reason text.

The handoff packet (`deceptionfield.handoff/1`, at `/findings/<id>/packet/` on the manager) carries `observation.detail` (what a network decoy kept of the request or connection, as described under [Finding evidence](#finding-evidence); null when the sensor sent none), `incident` (`INC-<id>`, the finding's incident), `severity` and `attack` (the rule's ATT&CK technique ids, empty for a rule the manager does not define). `disposition` is the finding's state, and each `reviews` entry adds `event`. It is one JSON file to hand to another team, sent as a download named `INC-<incident>-finding-<id>-handoff.json`. It is read with a signed-in session, not an API token.

#### Finding evidence

`GET /api/v1/findings/{finding_id}/evidence` answers with one object for every kind of finding. A finding you cannot see is a 404.

- **Always**: `finding`, `incident`, `rule`, `family`, `explanation`, `event_id`, `observed`, `received`, `site`, `sensor` (null when a token saw it), `action`, `outcome`, `source` (the address the evidence names; null when a log named none), `source_topology`, `attribution` (what that address does and does not establish), `attack` (ATT&CK technique ids) and `references` (MITRE ATLAS ids of a rule about an AI agent).
- **`family`** is `network`, `endpoint`, `token`, `cloud`, `identity` or `ai`, and says which of the blocks below are filled. The others are null.

| Block | Families | Fields |
| --- | --- | --- |
| `decoy` | `network`, `endpoint` | `listener`, `protocol` (`http`, `https`, `tcp`, `ssh` or `file`; empty when the revision no longer says), `port`, `placement`, `title`, `owner`, `audience`, `path`, `file_name`, `file_location`, `exception` (the automation exception that matched), `session` |
| `actor` | `endpoint` | `user`, `process`, `pid`: the local account and process the agent saw on its host, not a network identity |
| `token` | `token`, `cloud`, `identity`, `ai` | `kind`, `label`, `identifier` (what a log tripwire's hits are matched by: a key id or an account), `repeats` (later hits inside the same minute), `preview` (a link-preview service) |
| `request` | `token` (a URL token), `ai`, `network` (an HTTP decoy, from an agent or sensor that sends detail) | `method`, `path`, `query_names`, `user_agent`, `referer`, `headers` (`{name, value}`; a token keeps only `Accept-Language`, `X-Forwarded-For` and `Via`, an HTTP decoy also `Content-Type` and `Host`), `authorization` (`basic`, `bearer` or `other`: the scheme of an `Authorization` header, never its value) and `body` (an HTTP decoy only: `bytes` read, `declared` by `Content-Length`, `sha256`, `excerpt`, `redacted`) |
| `connection` | `network` (a TCP, SSH or [protocol](protocol-decoys.md) decoy) | `bytes_in`, `bytes_out`, `duration_ms`, `truncated` (the client sent more than the decoy reads), `excerpt`, `hex` (the first 64 bytes), `sha256`, `redacted`, `client_version` (an SSH client's version line), `local` (the address the decoy was reached on: a [decoy host](decoy-hosts.md)'s, or the agent's own), `facts` (`[{name, value}]` of what a protocol decoy read: SMB dialects, a repository, OIDs, a client library), `tool_fingerprint` (16 hex digits of how the client spoke) and `tool` (the tool it names, when known). A protocol decoy keeps no `excerpt`, `hex` or `sha256` |
| `credential` | `network` | A sign-in tried on a decoy: `method` (`basic`, `form`, `json`, `ntlm`, `ldap-simple`, `sasl`, `mysql`, `mssql`, `ftp`, `telnet`, `redis`, `vnc`, `snmp-community`, `rdp-cookie`, `bearer` or `ssh`), `username`, `domain`, `workstation`, `client_name`, `password_length`, `password_digest` (8 hex digits that are equal for a repeat of the same password), `shape` (`{length, classes, mask}`), `common` (one of the 10,000 most common passwords), `match` (the planted password it is, `breadcrumb:<id>` or `honey:<kind>:<id>`), `ntlm` (`{version, flags, os}`), `scheme` and `response_fingerprint` (a challenge-response's kind and keyed fingerprint), `cleartext_held` (an encrypted cleartext is held). There is no password field |
| `session` | `network` | What a client did in a decoy that kept it talking, from a sensor capturing for research: `commands`, `urls` (asked to fetch), `files` (`[{name, size, sha256}]`), `exploit` (a known attack by name) and `logged_in` |
| `payload` | `network` | A file a session asked a decoy to download, retrieved by the fetch worker, or a file written to an agent's SMB decoy under research capture (rule `payload-retrieved`): `url`, `sha256`, `sha1`, `md5`, `size`, `kind` (`elf`, `pe`, `mach-o`, `script`, `archive`, `html`, `text` or `data`, from its first bytes), `arch`, the `urls`, `ips` and `domains` in its printable strings, `lookups` (`urlhaus`, `virustotal`: what each said of its SHA-256) `stored` (whether the file is still held) and `uploaded`: for a file written to the SMB decoy, `share\name` (its `url` is then empty), null otherwise |
| `lookup` | `token` (a DNS token) | `name`, `type`, `labels` |
| `log` | `cloud`, `identity` | `provider` (`aws`, `azure`, `gcp`, `entra` or `ad`), `event` (an AWS event name, a GCP method or a Windows event id), `service`, `region`, `user`, `application`, `client_application`, `service_principal`, `resource`, `user_agent`, `error`, `event_id`, `reported_by` (the forwarder that posted an Active Directory event); AWS adds `principal_type`, `principal` (the caller's ARN), `principal_id`, `account` and `issuer` (the role a session came from); Entra adds `location` (city and country), `os` and `browser` |
| `agent` | `ai` | `request` (`tools/list`, `tools/call`, the method a task called, or `malformed`), `tool`, `arguments` (`{name, value}`), `argument_count`, `client`, `key` (`matched`, `other` or `absent`: whether a presented key was the bait key), `api_family` (`messages` or `openai`: whose API a honey key's path belongs to), `form`, `reader`; a honey key's hit adds `model`, `message_count`, `tool_count`, `stream` and `max_tokens`, and a task's hit `skill`, `part_count` and `part_bytes` |

- **Token configuration.** `token.label` and `token.identifier` are null for a reader whose strongest role on the finding's site is viewer (the client portal). Such a reader gets the token's `kind` only, as they cannot list the client's tokens either. The same holds for `token` in an incident's `timeline` and for `canary.label` in the handoff packet. Such a reader does not get who an AWS log event's caller was either (`log.principal`, `principal_id`, `account` and `issuer` are null, and the handoff packet leaves them out): they name the honey principal. What a source sent to a decoy (`request`, `connection`, `credential`) is the same for every reader of the finding.
- **Never returned.** A password tried on a decoy (except through the audited reveal of a research capture), a challenge-response, a token's bait secret, an Active Directory token's signing key, a key presented to a honey LLM endpoint, a message or prompt sent to one, the content of a task sent to a decoy agent, cookies, `Authorization` header values and query values. None of these is stored.
- **Passwords.** A sign-in tried on a decoy may carry a real person's password, typed by mistake or taken from a breach. The sensor sends its length, the first 8 hex digits of its SHA-256 and its shape. The manager does not store those digits as sent: it stores 8 hex digits of an HMAC of them under a key derived from its own secret, which is in no database row, record, notice or export. `password_digest` therefore tells a repeat of one password from a different one on this manager, across clients, and nobody who reads it can test a word list against it.
- **Research capture.** A sensor whose capture level is `research` (the default; see [Research capture](research.md)) also sends the cleartext of a password its protocol carries in clear (HTTP, FTP, Telnet, Redis, LDAP simple bind, SQL Server, SNMP, Cowrie). The manager encrypts it at once under a key derived from its own secret, keeps only the ciphertext for `[research] retention_days`, and shows it only through the audited reveal. A sensor at `standard` sends no cleartext, and one it sends anyway is dropped.
- **Challenge-responses.** NTLM (SMB, Remote Desktop, LDAP, SQL Server), MySQL and VNC answer a challenge instead of sending a password; Windows sends the signed-in user's NTLM response to any server it is pointed at. The sensor sends the challenge and the response; the manager tests them at once against this client's honey and breadcrumb passwords (`match`), stores only `response_fingerprint` (an HMAC of the response under its own key, without the challenge, so nothing stored can be cracked) and drops the rest.
- **Sent by the source.** `request.body.excerpt`, `connection.excerpt`, `connection.hex`, `credential.username`, the request path and header values, `agent.model` and `agent.skill` are chosen by whoever touched the decoy. They are printable ASCII (every other byte is a dot; `model` and `skill` keep printable Unicode) and cut to a fixed length by the agent and again by the manager. Show them as text; do not act on them. Before an excerpt is cut, values that look like a secret are replaced by `[redacted]`: fields named like a password, passcode, PIN, secret, token, credential or API key (in a form, a JSON object or a multipart form), `PASS`, `AUTH` and `LOGIN` lines, and `Authorization` and `Cookie` headers. Then `redacted` is true and the `sha256` and `hex` of those bytes are null, because they would let the secret be guessed back. The redaction goes by names and line shapes: a secret sent to a TCP decoy with nothing that marks it as one is kept in the excerpt like any other bytes.
- **Bounds.** Every text is at most 512 characters and every list at most 32 entries. What a hit keeps is cut shorter when it is recorded: 256 characters for a request or log field, 80 for a tool's, model's or skill's name and for each argument value, and at most 20 arguments. An HTTP decoy reads at most 4096 bytes of a request body and a TCP decoy at most 1024 bytes within 3 seconds; an excerpt is at most 256 characters, a path or header value 256, a user name 120, at most 16 query parameter names of 64 characters, and one observation's detail at most 8192 bytes of JSON, which is more than those limits add up to, so nothing a client sends can make its own request unrecordable. An event over any of these is refused whole (422).
- **Not recorded.** An HTTP decoy answers GET and HEAD and refuses every other method with 405, and a TCP decoy sends its banner and reads what the client sends first. A protocol decoy speaks its protocol until the sign-in and refuses it; with research capture some (Telnet, FTP, Redis, MySQL) let the client in and record what it does in `session`. An SSH decoy passes the connection to Cowrie: the manager keeps the client's version line and byte counts. A network observation from an agent or sensor older than 0.2.2 has no detail, so `request`, `connection` and `credential` are null. A request to a path that is a placement's does not repeat the path in the stored detail (`decoy.path` names it). GCP audit entries add nothing: the principal is the honey account itself.

### Incidents

An incident groups the findings of one client and site from one source: the network peer for retrievals, expired references and canary hits, or the sensor's host and the local user for decoy files. A finding joins its source's latest incident while that is unresolved and the finding was observed less than 6 hours after the incident was last seen. A resolved incident is reopened (actor `system`) by a finding observed less than 24 hours after it was resolved. Otherwise the finding opens a new incident. Both windows are measured on the observation time, so an event that arrives late (observed before the incident was last seen) can still join the incident, or reopen a resolved one, when it arrives; `last_seen` never moves back. People acknowledge, resolve and reopen incidents; each move takes the incident's findings with it and writes one audit event (`incident.acknowledge`, `incident.resolve`, `incident.reopen`).

Scoped to your sites like findings: an incident you cannot see is a 404. Acknowledging and resolving need the analyst or operator role on the incident's site (MSSP analysts and admins, client admins, site analysts and operators). Any one of your roles there counts: viewers and engineers get 403 unless one of their roles on the site is analyst or operator (an MSSP analyst who is also a site engineer may act).

| Route | Notes |
|---|---|
| `GET /api/v1/clients/{slug}/incidents` | The client's incidents on your sites; 404 when you see none of its sites. Filters as below |
| `GET /api/v1/incidents/matching` | How many unresolved incidents a filter matches that you can resolve now (`client`, `state`, `severity`, `assignee`, `behind` as for the list): `{count, read_only, items: [{id, findings}]}`. `read_only` are more that match, on sites where you only read. `items` (at most 5,000) is what `POST /api/v1/incidents/resolve` takes |
| `POST /api/v1/incidents/resolve` | Resolve several at once. Body `{incidents: [{id, findings}], reason, note}`: 1 to 50 incidents a call (repeat it for more), one of the reasons below, and optionally a note (at most 4000 characters) that goes on each. Each incident is moved on its own, with its own audit events, where your role on its site allows it. Answers `{resolved: [id], left: [{id, why}]}`: one that is not there, already resolved, not yours to act on, or that has more than `findings` findings by now (leave it out not to check) is left as it was. 403 when you act on no site at all. For its notices see [Notifications](notifications.md#delivery-order-and-retries) |
| `GET /api/v1/incidents` | Across clients: an MSSP role sees every client, others their own sites. Filter `client` (an unknown or invisible client gives an empty list). `behind=ai` keeps those with an AI agent likely or very likely behind them. Each has `driver`: `{verdict, text, signs: [{kind, what, at}]}`, `verdict` one of `none`, `thinking`, `likely`, `very-likely` ([what they mean](ai-attackers.md#the-verdict)) |
| `GET /api/v1/incidents/{incident_id}` | Adds `attack` (the sorted ATT&CK technique ids of its findings' rules) and `attack_names` (each id's name), `notes` (notes, assignments and expected marks, oldest first), `can_expect`, `timeline` (its findings, oldest first: id, rule, title, severity, disposition, resolution, observed, sensor, `canary` (true when a canary token saw it, so `sensor` is the stand-in for the site's tokens and not a deployed sensor), `token` (that token as in a [finding's evidence](#finding-evidence), or null), `evidence` (the path of the finding's evidence in this API) and `packet` (the path of its handoff packet on the manager)), `timeline_next` (null when `timeline` holds every finding; an incident with more than 200 answers with the first 200 and the cursor of the rest), `moves` (at, actor, event, state, reason) and `can_act` (whether you may acknowledge and resolve it) |
| `GET /api/v1/incidents/{incident_id}/findings` | The incident's findings a page at a time, oldest first, as in `timeline`: `{items, next_cursor}`. `cursor` is `timeline_next` or the last page's `next_cursor`; `limit` is 1 to 500 (200 when absent). `finding` starts the page at that finding instead (404 when it is not one of the incident's) |
| `POST /api/v1/incidents/{incident_id}/acknowledge` | No body. Moves its open findings to `acknowledged` |
| `POST /api/v1/incidents/{incident_id}/resolve` | Body `{reason}`: `benign`, `expected`, `contained`, `false-positive` or `duplicate`. Moves its open and acknowledged findings to `resolved` with that reason |
| `POST /api/v1/incidents/{incident_id}/reopen` | No body. Reopens a resolved incident and its findings (422 unless resolved); `reopened` counts it, the move is in its history and the audit log (`incident.reopen`), and its reopened notice goes out |
| `GET /api/v1/incidents/{incident_id}/assignees` | Analyst or operator on the incident's site. The usernames it can be given to: everyone with one of those roles there |
| `POST /api/v1/incidents/{incident_id}/assign` | Analyst or operator. Body `{username}`: one of the assignees, `me`, or null for nobody. 422 for anyone else. Audited (`incident.assign`) and a line in `notes` |
| `POST /api/v1/incidents/{incident_id}/notes` | Analyst or operator. Body `{text}` (1 to 4000 characters). 201 `{id, kind, author, text, created}`. Every reader of the incident sees notes, and the handoff packet carries them. Audited (`incident.note`) |
| `POST /api/v1/incidents/{incident_id}/expected` | Analyst or operator; `scope` `client` needs a client admin or an MSSP role. Body `{scope, duration, reason}`: `site` or `client`, `24h`, `7d`, `30d` or `permanent`, and why (1 to 200 characters). Marks the incident's source address as expected there and resolves the incident as `expected`; until the mark ends, that address's observations on those decoys are stored with it as their exception and raise no finding. 422 for a source that is not a network address, or one that reached the decoys only through a proxy. Audited (`expected-source.add`) |
| `GET /api/v1/clients/{slug}/expected-sources` | Readers of the client's sites. Its marks, active first: `{id, address, site, reason, until, created_by, created, incident, active}`; `site` null is every site |
| `DELETE /api/v1/expected-sources/{expected_id}` | Who could make the mark. Withdraws it: the address raises findings again. Audited |
| `GET /api/v1/incidents/{incident_id}/explanation` | Any reader of the incident. `{what, how_bad, actions, source, ai, summary, can_request}`: what the incident means, how bad it is and the ordered `actions` (`{key, text}`) to take, from a fixed playbook per rule (`source` is `playbook`). It never depends on AI. An incident with findings of several rules takes `what` and `how_bad` from its most severe rule and the actions of all of them. `ai` is `{provider, available, client_state}`; `summary` is the AI summary row, or `null` when none was asked for; `can_request` says whether you may ask for one now |
| `POST /api/v1/incidents/{incident_id}/summary` | No body. Analyst or operator on the incident's site. Asks for an AI summary and answers at once with the explanation object: 201 when this queued a new summary, 200 otherwise (a `failed` one is retried, a `stale` one refreshed, any other left as it is). 409 with the reason while the organization has no provider or the client is not opted in (see [AI](#ai)). Audited as `incident.summary.request` |

Each incident is `{id, client, client_name, site, source_kind, source, source_user, state, resolution, severity, opened, last_seen, acknowledged_at, resolved_at, reopened, findings, open_findings, source_profile, assignee}`. `client` is the client's slug and `client_name` its display name. `source_kind` is `peer` or `host`; `source_user` is empty for a peer. `state` is `open`, `acknowledged` or `resolved`; `resolution` is the resolve reason while resolved. `severity` is the highest of its findings'. `source_profile` is what open data says of a `peer` source, once the enrich worker has profiled it, else null: `{scope, category, country, country_name, continent, region, city, lat, lon, asn, as_org, routed, feeds: [{id, title, category}], ptr, ptr_confirmed, ptr_state, enriched, attribution}` (see [Source enrichment](enrichment.md)). The moves answer with the incident.

Lists are paginated (`limit` 1 to 100, default 50; `cursor` from `next_cursor`) and ordered by severity, then last seen, newest first; `sort=latest` orders by last seen alone (a cursor belongs to the order it came from). Filters: `assignee` (`me`, `none` or a username), `state` (repeat it for several, such as `?state=open&state=acknowledged`; all states when absent) and `severity`. The order keys change while you page: a joining finding can raise an incident's severity or move its `last_seen` forward, which moves it to a page you have already read (so this pass misses it), and retention can lower a severity, which moves it later (so it can appear twice). Deduplicate on `id`, and list again from the first page for a complete view. A value outside those lists is a 422. A move the incident's state does not allow (acknowledging a resolved incident, say) is a 422 with the reason.

A summary is `{state, reason, body, provider, model, requested_by, updated}`. The AI worker (`ai-worker`) generates it, never the request: `queued`, then `generating`, then `ready` with `body` (`{what, how_bad, actions}`, the same shape as the playbook's, with action keys from the same fixed list) or `failed` with a fixed `reason`. When the incident gains a finding or changes state, a ready summary becomes `stale`: its `body` is still returned until a refresh replaces it. The text is plain text; show it as such. A summary row is returned even after AI is turned off.

```sh
curl -s -X POST https://df.example.com/api/v1/incidents/42/resolve \
  -H 'Authorization: Bearer dft_XXXXXXXX...' -H 'Content-Type: application/json' \
  -d '{"reason": "expected"}'
```

### AI

AI is optional and off by default; [AI](ai.md) describes what is sent and how. Every screen, route and report works without it: incidents are explained from playbooks, plans come from templates and reports carry fixed recommendations.

A call to a provider is made only when both hold: the organization's `ai_provider` names an AI profile (`PATCH /api/v1/org`), and the client is opted in (`PUT /api/v1/clients/{slug}/ai`). Each client row carries `ai` (`on` or `off`) and `ai_available` (whether the organization has a usable provider).

The profiles are the `ai` section of [Settings](#settings) (`PUT /api/v1/settings/sections/ai`), or tables in `manager.toml`, one per profile:

```toml
[ai.hosted]
type = "openai"           # openai (any /v1/chat/completions server) or ollama
model = "your-model"
key_file = "secrets/ai-key"
# url: defaults to the provider's own for openai; required for ollama
# hosted = true           # false for a provider you run yourself; ollama defaults to false
# allow_private, allow_http: as for destination profiles
# redact = false          # local providers only
```

- The key stays in its file, or encrypted in the database when typed in Settings. It is read for each call and is never logged, audited or returned. `GET /api/v1/org` shows a profile's name, type and `hosted`, never its URL or key.
- Before a call to a hosted provider, every IP address, hostname, username, email address, client, site and sensor name and decoy label is replaced by a placeholder (`<ip-1>`, `<user-2>`), and free-text evidence (process names, request details) is left out. The answer's placeholders are replaced with the real values on the manager. A local provider gets the same placeholders unless its profile sets `redact = false`, and does get the free text.
- Evidence is sent as data, never as instructions, with no tools; an answer must match a closed schema or it is discarded. It is not asked for a second time.
- Each client may make 200 calls per UTC day (the `ai_daily_calls` setting). Past that a call is refused with `AI budget reached`.
- `GET /api/v1/clients/{slug}/persona` answers `{domain, domain_set, domain_generic, sensors: [{sensor, persona}]}`: the NetBIOS domain the client's decoys claim, whether an admin set it, and what each sensor reported its decoys drew ([Fingerprint resistance](fingerprinting.md#personas)). `PUT /api/v1/clients/{slug}/persona` with `{"domain": "CORP"}` (`""` goes back to one made from the name) and/or `{"reroll": true}`; the MSSP admin or the client's admin; audited as `client.persona`.
- `GET /api/v1/clients/{slug}/canary-address` answers `{address, used, default}`: where the client's [canary links](canaries.md#settings) point, for its admins. `PUT /api/v1/clients/{slug}/canary-address` with `{"address": "https://links.example.com"}` (`""` for the common one) sets it; MSSP admin only; audited as `client.canary_address`.
- `GET /api/v1/clients/{slug}/any-bait` answers `{on, passwords, limit, complete}`: whether the client's decoys recognise [passwords planted at any client](breadcrumbs.md#used-at-another-client), for MSSP roles only. `PUT /api/v1/clients/{slug}/any-bait` with `{"on": true}` sets it; MSSP admin only; audited as `client.any_bait.on` or `.off`. A finding's evidence then has `elsewhere` (`{client, name, incident, side}`), `null` for a client's own people.
- `GET /api/v1/clients/{slug}/deception` answers `{trails, maze, leads}`: whether [what lies in the client's decoys leads from one to the next](trails.md), and where to (`{sensor, decoy, to_sensor, to_decoy, protocol}`, never a password). `PUT /api/v1/clients/{slug}/deception` with `{"trails": true}` (or `false`) sets the switch; the MSSP admin or the client's admin; audited as `client.trails.on` or `.off`. `{"maze": true}` makes its web decoys an [intranet without an end](ai-attackers.md#the-intranet-without-an-end), audited as `client.maze.on` or `.off`.
- `GET /api/v1/clients/{slug}/llm-replies` answers `{on, active, provider, reason}` for [decoy replies](llm-replies.md): the client's switch, whether its decoys get replies now, from which self-hosted profile, and why not. `PUT /api/v1/clients/{slug}/llm-replies` with `{"on": false}` (or `true`) sets the switch; the MSSP admin or the client's admin; audited as `client.llm_replies.on` or `.off`.

### Settings

Install settings an MSSP admin edits in the console (**Settings**): see [Configuration](configuration.md#settings-in-the-console).

| Route | Notes |
|---|---|
| `GET /api/v1/settings` | MSSP admin (404 for anyone else). Every install setting: `tabs`, `keys` (`[{key, label, kind, help, choices, low, high, value, source, editable, restart, tab}]`; a secret's `value` is only `{set}`) and `sections` (`[{name, label, tab, source, editable, named, value, form, hidden}]`; `form` says how to draw it, `hidden` names the entries saved in the console that do not apply while manager.toml has the table). `source` is `host` (manager.toml or the environment: read-only here), `console` or `default`. See [Configuration](configuration.md#settings-in-the-console) |
| `PUT /api/v1/settings/keys/{key}` | MSSP admin, from a session whose second factor is under 15 minutes old (403 `step_up_required` otherwise, and always for a token). Body `{value}`. 422 with the rule for an invalid value, a key pinned in manager.toml, or one only the deployment sets. Audited (`setting.change`, never a secret's value) |
| `DELETE /api/v1/settings/keys/{key}` | MSSP admin, as for PUT (step-up). Drops the console's value: the host value or the default applies again. Audited (`setting.reset`) |
| `PUT /api/v1/settings/sections/{name}` | MSSP admin, as for a key (step-up). Body `{value}`: the whole section (`ai`, `cloud`, `organization`, `intelligence`, `destination_profiles`, `peer_lists`), validated as manager.toml would be. A `*_file` field takes `{"secret": "..."}` (stored encrypted; the field becomes a `db:` reference) or keeps its reference; a host path is refused (it can be named only in manager.toml), and an archive `path` must be under `exports/`. 422 when pinned or invalid. Audited |
| `DELETE /api/v1/settings/sections/{name}` | MSSP admin, as for a key (step-up). Drops the console's section and its secrets. Audited |
| `GET /api/v1/settings/reachability` | MSSP admin. `entry` (`{mode, host}`: `caddy`, `tunnel` or `none`, as the deployment says), `public_url` (the canary link base, else the public address), `dns_zone`, and `latest`: the newest self-test `{id, actor, requested, completed, ok, target, checks}`, each check `{id, label, state, detail, fix}` with `state` `ok`, `warn`, `fail` or `skip`; `completed` and `ok` are null while it waits. See [Reachability](reachability.md) |
| `GET /api/v1/settings/health` | MSSP admin. Install health: `services` (`[{service, profile, state, version, host, at, started}]`, `state` `ok`, `stale`, `missing` or `off` for an optional service that never ran), `migrations` not applied, `disks`, `queue` (`{waiting, lag_s, state}`), `certificate` (from the last self-test), `backups` (`{state, dir, last, files, requested}`, `state` `ok`, `stale`, `failed`, `none` or `unavailable`) and `problems` (`[{level, text}]`, `fail` first). See [Backups](backups.md#install-health) |
| `GET /api/v1/settings/agent-updates` | MSSP admin. How the agents' update to the bundled version goes: `{version, started, due, everyone, by, held, waiting, released, failed, first, total, done}`, or null when there is none to make. `waiting` lists the clients whose agents wait (`{client, why}`), `released` says whether the others go on, and `failed` counts the agents that put it back and will try again. See [Automatic updates](agent.md#automatic-updates) |
| `POST /api/v1/settings/agent-updates/everyone` | MSSP admin, recent second factor. Stops waiting, also when the update is held, and has agents that put it back try again; 409 when nobody waits. Audited |
| `GET /api/v1/approvals` | MSSP admin. What one admin asked for and [another has to approve](approvals.md): `[{id, what, changes, asked_by, asked, state, decided_by, decided}]`, open ones first. `changes` holds `{field, before, after}`: a text, a whole list or null, and for a secret only `set` or `changed` |
| `GET /api/v1/approvals/waiting` | MSSP admin. `{waiting}`: how many open requests of other admins you could answer; 0 while no second admin is needed |
| `POST /api/v1/approvals/{approval_id}/approve` | MSSP admin other than the one who asked, recent second factor. 409 for your own or one no longer open. Audited |
| `POST /api/v1/approvals/{approval_id}/refuse` | As above; also takes your own back |
| `GET /api/v1/settings/updates` | MSSP admin. `{current, build, known, enabled, available, latest, published, notes, checked, error, waiting}`: what runs, and the newest release the worker saw. `available` is null unless it is newer; `known` is false for a development build; `waiting` is true until a check that was asked for is done. See [Updates](backups.md#updates) |
| `POST /api/v1/settings/updates/check` | MSSP admin. 202: the worker looks within a minute. 409 while `updates.check` is off |
| `POST /api/v1/settings/backups/now` | MSSP admin. 202 `{id}`: the backup service takes a backup within a minute (one request waits at a time). Audited (`backup.request`) |
| `GET /api/v1/settings/diagnostics` | MSSP admin. A zip for a support request: `about.json`, `health.json`, `settings.json` (values as the console shows them: a secret only as set or not), `sections.json` (entry names only), `counts.json`, `recent-errors.txt` (the manager's last 200 warnings) and `README.txt`. Audited (`diagnostics.download`) |
| `POST /api/v1/settings/reachability/test` | MSSP admin. 202 `{id}`: queues a self-test for the worker (one waits at a time; a second request answers the waiting one). Audited (`reachability.test`) |

### Campaigns

| Route | Notes |
|---|---|
| `GET /api/v1/campaigns` | MSSP admins and analysts (others 404). `?days=` 1 to 365 (default the `campaigns.days` setting). `{days, campaigns: [{id, indicators: [{kind, value, tool}], sources: [{ip, hits}], source_count, clients, hits, first, last, severity}], common: [{kind, value, sources}]}`. See [Campaigns](campaigns.md) |

### Pull-only feeds

Exports a firewall, MISP, Suricata or Prometheus pulls ([Feeds](feeds.md)). Each answers `Cache-Control: no-store`. They take a session or a token of an MSSP admin or analyst; a **feed token** (scope `feeds`) is refused on every other route, and on these it can only read. Anyone else gets 404.

| Route | Notes |
|---|---|
| `GET /api/v1/feeds/blocklist/{name}` | `{slug}.txt` (one address a line), `{slug}.csv` (`address,first_seen,last_seen,severity,incidents,clients,rules`) or `{slug}.json`, for a list defined below. Never lists private, documentation, the manager's own, trusted-proxy or expected addresses, nor `feeds.never` |
| `GET /api/v1/feeds/misp/{name}` | A MISP feed: `manifest.json`, `hashes.csv` and `{uuid}.json` events (ip-src, user-agent, url, sha256; TLP and ATT&CK tags; no client names) |
| `GET /api/v1/feeds/suricata.rules` | Suricata/Snort rules: IP reputation rules and content rules for exploits seen; sids from `feeds.suricata_sid` |
| `GET /api/v1/feeds/metrics` | Prometheus text: observations, findings, incidents, deliveries, sensors, heartbeat age and delivery queue lag |
| `GET /api/v1/feeds/settings/blocklists` | MSSP admin, not with a feed token. The lists: `[{slug, clients, min_severity, days, limit, min_sensors, created_by, created, updated}]` |
| `POST /api/v1/feeds/settings/blocklists` | MSSP admin. `{slug, clients (null: all), min_severity, days, limit, min_sensors? (1 to 10)}`; 201, 409 for a slug in use, 422 for an unknown client or an empty `clients` list; audited `blocklist.create` |
| `PUT /api/v1/feeds/settings/blocklists/{slug}` | MSSP admin. The same fields but the slug; audited `blocklist.update` |
| `DELETE /api/v1/feeds/settings/blocklists/{slug}` | MSSP admin; 204; audited `blocklist.delete` |
| `GET /api/v1/feeds/settings/tokens` | MSSP admin. The feed tokens, without their secrets |
| `POST /api/v1/feeds/settings/tokens` | MSSP admin, from a session with a recent second factor (403 `step_up_required`, always for a token). `{name, days}`; 201 with the token once (`dft_...`), never shown again; audited `token.issue` |
| `DELETE /api/v1/feeds/settings/tokens/{token_id}` | MSSP admin; 204; audited `token.revoke` |

### Destinations, routing and the delivery log

See [Notifications](notifications.md) for the channels, the notice body and how routing is decided. Incident notices go to destinations at two scopes: `org` (every client, unless its filter or the client's routing says otherwise) and `client` (that client only). Site destinations, which carry observation records, stay on the manager's Destinations page.

An MSSP admin edits org destinations and routing. A client's destinations are edited by its client admin or an MSSP admin. An MSSP analyst reads both scopes. A client you hold no role on is a 404, and so is an org destination addressed by id when you hold no organization role; otherwise a missing right is a 403.

| Route | Notes |
|---|---|
| `GET /api/v1/destination-profiles` | Query `scope` (`org`, the default, or `client`) and `client` (required for client scope, refused otherwise). The approved profiles (Settings, Destinations, or `manager.toml`) a destination of that scope may use, as `{name, type}`: a profile with neither `sites` nor `clients` serves org scope, one whose `clients` holds the client serves that client |
| `GET /api/v1/destinations` | Org destinations, or with `?client=` that client's own. Each is the latest revision of its name |
| `POST /api/v1/destinations` | Body `{scope, client, name, profile, options, enabled, previous}`. 201 with the destination. `previous` is the `id` you are replacing (0 for a new name); anything else is a 409, and so is a name already used in another scope (org scope and every client's scope share one set of names). A profile that scope may not use, options that do not validate for the profile's type, and options naming an endpoint, a secret or a file are 422. `enabled: false` stops new notices; it also works after the host withdrew the profile |
| `POST /api/v1/destinations/{destination_id}/probe` | Edit rights. No body. `{probe}`: the worker sends a test and fills in `completed` and `result`; read it back as the destination's `last_probe`. A probe still open is returned again and nothing is added. 409 when `destination_id` is no longer the latest revision |
| `GET /api/v1/clients/{slug}/routing` | `{modes}`: for every notice type `inherit` (org and client destinations), `override` (the client's only) or `off` (none) |
| `PUT /api/v1/clients/{slug}/routing` | MSSP admin. Body `{modes}`; replaces the stored modes, and a type left out inherits. An unknown type or mode is a 422 |
| `GET /api/v1/destinations/{destination_id}/deliveries` | The destination's notices across all of its revisions, by due time, newest first. Paginated (`limit` 1 to 100, default 50; `cursor`). Filter `state` |
| `POST /api/v1/deliveries/{delivery_id}/replay` | No body. Queues a `rejected` delivery again and answers with it; any other state is a 409, and so is a destination that is switched off. It goes to the destination as it is now. A notice needs edit rights on its destination's scope; an observation record's delivery needs the operator role on its site |

A destination is `{id, scope, client, name, type, profile, options, enabled, actor, created, last_probe}`. `id` is its latest revision, so it changes with every save. `profile` is the name of the approved profile; the endpoint and the secret file paths it holds are never returned, stored in the audit log or accepted in `options`. `options` holds `filter` (`min_severity`, `events`, and at org scope `clients`) and the type's own fields (such as `to` for email), as stored after validation. `last_probe` is `{id, actor, requested, completed, result}` or null; `result` is one of a fixed set of sentences, such as `Test delivered` or `Access confirmed`.

A delivery is `{id, kind, incident, event, state, attempts, reason, due, replays}`. `kind` is `notice` or `record` (then `incident` is null and `event` empty). `state` is `queued`, `leased`, `written`, `acknowledged`, `delayed` or `rejected`. `reason` is a fixed vocabulary, never the destination's own text. `replays` counts how often it was queued again.

```sh
curl -s -X POST https://df.example.com/api/v1/destinations \
  -H 'Authorization: Bearer dft_XXXXXXXX...' -H 'Content-Type: application/json' \
  -d '{"scope": "org", "client": null, "name": "soc-chat", "profile": "soc-slack",
       "options": {"filter": {"min_severity": "high"}}, "enabled": true, "previous": 0}'
```

### Sensors

| Route | Notes |
|---|---|
| `GET /api/v1/sensors` | Filters `client`, `site`. Name, client, site, group, seen, retired, healthy (reporting, with no `fail` problem), reporting (it reported within 90 seconds, whatever it said), agent (the agent block of its last report, or null for a sensor that is not an agent), problems (the same `problems` as its status, worst first), capture (what its protocol decoys capture: `research` or `standard`), capture_own (its own setting; null follows the host default) and packet_capture (its opt-in packet capture settings; null while off) |
| `POST /api/v1/sensors/{name}/revoke` | Client admin or MSSP admin. 204. Replaces the sensor credential, so its next request is refused 403, and retires the sensor in the same transaction (audited once). The CLI `revoke` stays credential-only |
| `PUT /api/v1/sensors/{name}/capture` | MSSP admin. Body `{capture}`: `research`, `standard`, or null to follow the host default (`[capture] default`). Answers the sensor; audited (`sensor.capture`). 422 for another value. Takes effect at the sensor's next sync |
| `PUT /api/v1/sensors/{name}/silence` | Client admin or MSSP admin. Body `{minutes}`: 5 to 1440, or null for 15. How long the agent may be silent before that is a failure. Answers the sensor; audited (`sensor.silence`) |
| `PUT /api/v1/sensors/{name}/group` | Client admin or MSSP admin. Body `{group}` (at most 50 characters). Moves the agent to a group; plan items aimed at a group follow it. Answers `{sensor, placed, withdrawn}` (item ids); audited (`sensor.group`) |
| `PUT /api/v1/sensors/{name}/identities` | Client admin or MSSP admin. Body `{per_address?, identities?}`; an identity is `{id, addresses?, listeners?, windows_name?, linux_name?, domain?, os?}` with at least one address or listener ([Several servers on one agent](fingerprinting.md#several-servers-on-one-agent)). A new revision of the manifest; an empty body makes it one server again. Answers `{supported, per_address, listeners, identities, reported}`; audited (`sensor.identities`). 422 when two claim the same address and decoy, or for a sensor that serves nothing yet |
| `PUT /api/v1/sensors/{name}/packet-capture` | MSSP admin. Body `{enabled, settings?}`: turns the sensor's opt-in packet capture on, with any of `snaplen` (64–65535), `ring_mb` (8–512), `before_s` (0–300), `after_s` (0–600) and `daily_mb` (1–2048) over the defaults (65535, 64, 30, 60, 200), or off. Answers the sensor, whose `packet_capture` is then those settings (null while off); audited (`sensor.packet-capture`). 422 for a value outside its range. Takes effect at the agent's next sync. See [Packet capture](packet-capture.md) |
| `GET /api/v1/sensors/{name}` | One sensor |
| `GET /api/v1/sensors/{name}/status` | Anyone who sees the sensor. Its status from its last report: `state` (as in monitoring), `seen`, `agent`, `health` (what the agent sent of itself: `uptime_s`, `memory_bytes`, `goroutines`, `disk_free_bytes` of its state directory, `clock`, its own `addresses` and the packet `capture` block; null from a sensor that sends none), `clock_skew_s` (its clock against the manager's), `listeners` (`id`, `state`, `reason`, `port`, `reached`), `files`, `watch`, `backlog`, `oldest_pending`, `loss`, `update` (how its last automatic update ended, or null), and `problems`: `[{level, code, text}]`, `fail` first. See [Agent health](agent.md#health-and-status) |

### Monitoring

Read-only, for any role on the client. Nothing here is stored: every value is derived from the sensors' last reports, the incidents and the delivery queue when you ask, and is one of a fixed set of states. See [Monitoring](monitoring.md) for the states in full, the ranking and the portal.

| Route | Notes |
|---|---|
| `GET /api/v1/monitoring/overview` | `{clients: [...]}`: one row per client you can see, the one that most needs attention first |
| `GET /api/v1/clients/{slug}/monitoring` | `{coverage, surfaces, sensors, decoys, deliveries}` for one client |
| `GET /api/v1/clients/{slug}/reach` | Whether the client's machines reach its decoys: `ready`, what can be checked (`agents`, `decoys`, `without`, `unchecked`), when the next may start (`again`) and the `last` check, one row per agent with what it could not reach. See [Check reach](monitoring.md#check-reach) |
| `POST /api/v1/clients/{slug}/reach` | Start a check: 202 with the same body. Client admin or MSSP admin; 400 with nothing to check or within ten minutes of the last. Poll the GET until `last.running` is false |

An overview row is `{slug, name, open_incidents, worst_severity, coverage, sensors, decoys, deliveries, attention}`. `open_incidents` counts incidents not resolved and `worst_severity` is the highest among them (`null` with none). `sensors`, `decoys` and `deliveries` are `{state: count}` with every state present. `attention` counts sensors that are `stale` or `silent`, decoys that are `drifted`, `absent` or `failed`, and deliveries that are `failing` or `backlog`. Rows are ordered by worst open severity, then open incidents, then `attention` (all descending), then slug.

| List | Row | States |
|---|---|---|
| `sensors` | `{name, site, mode, state, seen, version}`; `mode` is `network` or `endpoint`, `version` the agent's (`null` for a sensor that is not an agent) | `healthy` (reported within 90 seconds), `stale` (within 15 minutes), `silent` (longer ago), `never` (no report yet), `retired` |
| `decoys` | `{sensor, decoy, kind, state, reason, touched}`; `kind` is `listener` or `file`, `reason` is set only for `failed` | `ok`, `starting`, `drifted`, `restoring`, `absent`, `failed`, `unknown`. Every decoy of a sensor that is not `healthy` is `unknown`: an old report is not evidence. A retired sensor has none |
| `surfaces` | `{surface, state, detail, touched}` for `network`, `endpoint`, `tokens` (URL and DNS tokens), then `identity` and `cloud` when the profile names them or the client has such a tripwire, then `ai` when the profile names `ai-tools` or the client has an AI-agent tripwire, then the surfaces of the profile that nothing can cover yet | `protected` (network: a healthy network sensor with a listener that is `ok`; endpoint: a healthy agent with a decoy file that is `ok`; identity and cloud: an active honey account or credential that something watches, which is a cloud connector of its type in state `ok`, or nothing at all for an AD account; tokens: an active URL or DNS token; ai: an active AI-agent tripwire), `degraded` (sensors, but none such), `unprotected`, `planned` |
| `deliveries` | `{destination, scope, type, state, pending, delayed, rejected_24h, oldest_pending, last_probe}`, one per enabled destination that carries the client's records (`scope` `site`) or incident notices (`org`, `client`). `pending` includes the delayed ones; `last_probe` is the fixed sentence of the last completed test or `null`. No config, address or secret is returned | `failing` (a delivery rejected in the last 24 hours, or the last test failed), `backlog` (the oldest waiting delivery is over 5 minutes old), `idle` (nothing ever sent), `ok` |

`coverage` is the percent of the surfaces not `planned` that are `protected`, `null` until the client has a saved profile. It is the same number as `coverage` in [Clients](#clients).

When your role on the client is `client_viewer`, a delivery row at `org` scope gives the destination's type in `destination` in place of its name.

### Operations

The sensor-level work that used to have its own pages, for people with a site role (viewer, analyst, engineer, operator). Everything is filtered to the sites you hold a role on: another site's sensor, deployment or observation answers 404, and a role too weak for a write answers 403. Lists are 30 a page (`page`, `count`). The console shows these under **Operations** (`/app/ops`); the old `/overview/`, `/deployments/...`, `/fleet/...` and similar addresses redirect there.

| Route | Notes |
|---|---|
| `GET /api/v1/operations/overview` | Filter `site`. What needs attention: `active` sensors, `stale_count` and `stale` (no current report), failing binds, losses, receipt and delivery problems, and `can_enroll` (operator on a site) |
| `GET /api/v1/operations/findings` | Filters `q` (title, placement or peer), `site`, `audience`, `rule`, `disposition`, `sort`. Newest first, with each finding's incident and state; `choices` lists the filter values present |
| `GET /api/v1/operations/observations` | Filter `q` (event id, placement or action). Every observation on your sites, newest first |
| `GET /api/v1/operations/observations/{observation_id}` | One observation as the sensor sent it: where, when, the peer and its topology, the placement at the time, the exception it matched, the records sent, its finding, and for a token a `canary` block. A viewer does not see a token's label or a log event's caller |
| `GET /api/v1/operations/placements` | The placements your sensors have had, 30 a page: `{items, page, pages, count}`, each with its definition (current, or its last), whether the desired revision still has it (`current`), and its latest ten findings. `page`, and `q` to search the sensor, site, id, title and owner |
| `GET /api/v1/operations/deployments` | The deployments (sensors) you can see, with site, generation and your role |
| `GET /api/v1/operations/deployments/{name}` | The manifest as YAML (`source`), `generation`, your `role`, the `ops` it allows (operator: validate, plan, apply, reset, retire; engineer: validate, plan, apply for placement changes only; others: none), each listener as requested and as reported, `revisions`, `changes` and `can_commission` |
| `POST /api/v1/operations/deployments/{name}/preview` | Body `{source, generation, simulation?, scenarios?, cases?}`. Validates and returns `{diff, ticket, analysis}`. `ticket` is set when your role may apply the change and is good only for you and that generation. `simulation` `compare-scenarios` (YAML `schema_version: 1`, 2–20 scenarios) or `test-exceptions` fills `analysis` and gives no ticket. 422 for an invalid manifest or a stale generation |
| `POST /api/v1/operations/deployments/{name}/actions/{operation}` | Body `{generation, ticket?, revision?}`. `apply` (with the preview's ticket), `reset`, `retire`, or `rollback` to `revision`, as `ops` allow. Answers the deployment as the GET does; recorded as a change with who did it, and audited (`deployment.apply`, `.reset`, `.retire`, `.rollback`) |
| `GET /api/v1/operations/deployments/{name}/checks` | Trip tests of the sensor: the restricted placements and destinations a new one can use (`choices`), whether the sensor can run one (`capable`), and the latest ten |
| `POST /api/v1/operations/deployments/{name}/checks` | Operator. Body `{placement, destination}`. 201 `{id, path, tokenized, marker, expires}`: fetch `path?df_check=<marker>` from the client network within ten minutes. At most 20 pending per sensor. Audited (`trip-test.issue`, never the marker) |
| `GET /api/v1/operations/deployments/{name}/checks/{check_id}` | Follows one trip test: listener ready, observation committed, finding raised (or the exception it matched), record delivered, `expired` |
| `POST /api/v1/operations/deployments/{name}/checks/{check_id}/search` | Operator. 202: the worker searches Elasticsearch for the trip test's event id. 422 until the record is acknowledged |
| `GET /api/v1/operations/sensors/{name}/runtime` | The sensor's runtime settings as reported (effective, applied revision, reason) and as requested, their `revisions`, the field limits, and `editable` (operator, and the sensor reports runtime) |
| `POST /api/v1/operations/sensors/{name}/runtime` | Operator. Body `{previous, op, profile?, revision?, ticket?}`: `set` a profile (interval 0.1–15 s, max_events 1–2000000, max_bytes 262144–4294967296, recovery_fresh_slots 0–50, preferred_collector below the sensor's collector count), `restore` a revision, `preview-group` the applied revision to the sensor's group (a ticket) and `apply-group` it. 409 when `previous` is not the latest revision |
| `POST /api/v1/operations/enrollment` | Operator on `site`. Body `{site, name, group?}`. 201 `{name, token}`: a Docker sensor's bootstrap key, shown once. Audited (`sensor.enroll`) |
| `GET /api/v1/operations/fleet` | Filter `q` (sensor or site name). Sensors with their listeners as last reported and, per destination, pending, rejected and the oldest waiting record |
| `GET /api/v1/operations/fleet/{name}/{destination}` | Filters `cutoff` (ISO time, UTC by default; not in the future), `page`. One sensor's records to one destination, 30 a page with their replays, recovery timing since `cutoff` (`metrics`) and the last 15 one-minute samples (`history`); `operator` says whether you may replay |
| `POST /api/v1/operations/fleet/{name}/{destination}/replay` | Operator. Body `{record}`: a rejected record's delivery id. 409 while the destination is switched off. 202; queued again and recorded with who asked; audited (`delivery.replay`) |
| `GET /api/v1/operations/destinations` | Observation-record destinations of your sites: each one's latest revision, the approved profiles an operator can choose, and its last test |
| `POST /api/v1/operations/destinations` | Operator. Body `{site, name, previous, op, profile?}`: `save` from an approved profile, `disable`, or `probe` (queue a test). 422 for a stale `previous` or a profile not offered to the site. Audited (`destination.save`, `.disable`, `.probe`) |
| `GET /api/v1/operations/findings/{finding_id}/intelligence` | Analyst or operator. A finding's assessment, its chronology and its STIX 2.1 handoff: the exact bundle, the site's TAXII collection and a ticket to approve it |
| `POST /api/v1/operations/findings/{finding_id}/intelligence` | Analyst or operator. Body `{ticket}`. 201: the previewed bundle is queued to the TAXII collection; 422 when the ticket no longer matches the bundle. Audited (`intelligence.approve`) |

### Reports

One PDF report per client and month: incidents, time to acknowledge, coverage, fleet, usage and recommendations, under the organization's name, colour and logo. The workers render last month's report for every client on the 1st, and any finished month on request. See [Monthly client reports](reports.md).

| Route | Notes |
|---|---|
| `GET /api/v1/clients/{slug}/reports` | Any role on the client. A list of reports, newest month first |
| `POST /api/v1/clients/{slug}/reports` | Client admin or MSSP admin. Body `{month}` (`YYYY-MM`), optionally `regenerate: true`. 201 with the new report, or 200 with the existing one. A `failed` report is queued again; a `ready` one only with `regenerate` (its PDF is gone until the new one is ready). A month that has not ended, a month that ended before the client was added, or a month not written `YYYY-MM` is a 422 |
| `GET /api/v1/clients/{slug}/reports/email` | Any role on the client. `{recipients, destination}`: who gets each scheduled report by email, and the email destination it goes through (`null` until **Settings, Reports** names a usable one) |
| `PUT /api/v1/clients/{slug}/reports/email` | Client admin or MSSP admin. Body `{recipients}`: at most 10 addresses (duplicates dropped); a malformed one is a 400 naming it. Audited as `client.report_recipients.set` |
| `GET /api/v1/reports/{report_id}` | Any role on its client. The report, its `client`, and `data`: everything the PDF shows, `null` unless `ready` |
| `GET /api/v1/reports/{report_id}/pdf` | Any role on its client. The PDF as an attachment named `<client>-<YYYY-MM>.pdf`; 409 unless `ready` |

A report is `{id, month, state, reason, requested_by, created, rendered, sha256}`. `state` is `queued`, `rendering`, `ready` or `failed`. `reason` is set only for `failed` and is `Render failed` or `Month not finished`; the cause of a failed render is in the worker's log. `requested_by` is empty for a scheduled report. `rendered` and `sha256` (of the PDF) are set only while `ready`. Requests and regenerations are audited as `report.request` and `report.regenerate`.

`data` is `{organization, footer, client, month, generated, incidents, acknowledge, coverage, fleet, usage, notice_destinations, recommendations, narrative}`. `narrative` is `null`, or one paragraph an AI provider wrote from the report's figures (counts only; no name is sent) when the organization has a provider and the client is opted in (see [AI](#ai)); the PDF prints it under `Summary` and says an AI model wrote it. Only the AI worker asks for it, so such a client's report is rendered by the AI worker; a report still `queued` after 10 minutes (no AI worker runs) is rendered by the worker without it. A report never fails on it: without a usable answer the paragraph is left out. `incidents` counts those created in the month: `total`, `by_severity`, `by_resolution`, `open` (not resolved when rendered), `unacknowledged_24h` (every incident of the client open for over 24 hours when rendered) and `top` (up to ten, highest severity first: `ref`, `title` of its first finding, `severity`, `state`). `acknowledge` is `{n, median_seconds, p90_seconds}` over the month's incidents that are acknowledged, `null` values with none. `coverage` (`as_of`, `score`, `surfaces`) and `fleet` (`sensors` and `decoys` as `{state: count}`) are as of the render, as in [Monitoring](#monitoring). `usage` is the month's row from [Usage](#usage) without the client, or `null`. `recommendations` is a list of `{key, text}` from a fixed table.

```sh
curl -s -X POST https://df.example.com/api/v1/clients/acme/reports \
  -H 'Authorization: Bearer dft_XXXXXXXX...' -H 'Content-Type: application/json' \
  -d '{"month": "2026-11"}'
curl -s https://df.example.com/api/v1/reports/7/pdf -H 'Authorization: Bearer dft_XXXXXXXX...' -o acme-2026-11.pdf
```

The CLI renders a finished month at once, without storing a report: `deceptionfield report --client acme --month 2026-11 [--out report.pdf]`.

### Usage

What each client used per month, for billing; see [Usage metering](usage-metering.md). An MSSP admin or analyst sees every client; a client admin their own clients; a client viewer gets 403. Naming a client you cannot see is 404.

| Route | Notes |
|---|---|
| `GET /api/v1/usage` | Query `from` and `to` (months as `YYYY-MM`, both included, at most 36 months) and optionally `client`. A list of rows, ordered by month then client |
| `GET /api/v1/usage.csv` | The same rows as a CSV attachment, with a header line |

A row is `{client, client_name, month, events, peak_sensors, peak_decoys, peak_tokens, complete, ai_calls, ai_tokens}`, and the CSV has those columns in that order. `ai_calls` counts the calls made to an AI provider for the client in the month (see [AI](#ai)) and `ai_tokens` their tokens, in and out; both are 0 without AI. `events` counts the observations the manager accepted in the month. The peaks are the highest day of the month: sensors that reported that day, the listeners and decoy files they reported, and canary tokens enabled that day. Days are UTC. `complete` is `true` once every day of the month is closed, after which the row never changes; until then the figures can still rise. A client has a row only for months in which the worker measured it. In the CSV a text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with `'`, so a spreadsheet does not read it as a formula. A month that is not `YYYY-MM`, or a range that is reversed or too long, is a 422.

```sh
curl -s 'https://df.example.com/api/v1/usage.csv?from=2026-11&to=2026-12' \
  -H 'Authorization: Bearer dft_XXXXXXXX...' -o usage.csv
```

The CLI writes the same CSV for every client, archived ones included: `deceptionfield usage export --from 2026-11 --to 2026-12 [--client acme] [--out usage.csv]`.

### Audit

| Route | Notes |
|---|---|
| `GET /api/v1/audit` | Paginated, newest first. Filters `client`, `action`. Each event has id, at, actor, action, client, target_type, target_id, detail |

An MSSP admin sees every event. A client admin sees only their clients' events. Anyone else gets 404. The log is append-only.

## Known limitations

- Site names are unique across the whole install. Creating a site with a taken name returns "Site name is not available" without saying which client owns it, but the fact that the name is taken is visible. Prefix site names with the client slug, such as `acme-hq`.
- Accepting an invitation with a taken username says so, so anyone holding a valid invitation, including the admin who made it, can test whether a username exists.
- Sensor names are also unique across the whole install. Enrolling a sensor whose name is already in use fails, so an operator of any site can tell whether that name exists, even when it belongs to another client. Use client-prefixed sensor names, such as `acme-hq-web1`.
