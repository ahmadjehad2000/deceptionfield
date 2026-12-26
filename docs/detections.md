# Custom detections

Your own rules over what the decoys see, written as YAML. A detection names what it matches in an observation
and what to raise when it does. The default worker runs every enabled detection on each new observation, beside
the built-in rules, and a match raises a finding in the source's incident. That finding then gets the same
notices, SIEM records, PSA tickets and AI summaries as a built-in one.

Write detections in the console (**Detections**, for organization members; the MSSP admin edits) or keep them
in a Git repository and sync them with the command line (see [Detections as code](#detections-as-code)).

## A detection

```yaml
id: smb-admin-spray                 # lower-case letters, digits, hyphens; the rule is custom-smb-admin-spray
title: Admin accounts sprayed at an SMB decoy
severity: high                      # low | medium | high | critical
attack: [T1021.002, T1110.003]      # MITRE ATT&CK technique ids (optional)
why: >-
  One source tried at least three sign-ins with administrator-style accounts against an SMB decoy within ten
  minutes.
group_by: peer                      # peer (default) or host: which incident the finding joins
scope: {clients: all}               # or a list of client slugs: [acme, beta-law]
match:                              # every entry must hold
  protocol: smb
  credential.user|in: [administrator, admin, root]
any:                                # at least one entry holds (optional)
  source.listed: true
  source.category: tor-exit
not:                                # no entry holds (optional)
  peer|cidr: 10.20.0.0/16
threshold: {count: 3, within: 10m, by: peer}   # optional
playbook: credential-theft-and-spray            # optional: a playbook pack to apply (see playbook-packs.md)
```

A detection needs `match` or `any`. `why` is stored as the finding's reason, and shown on the incident and in
every notice. `group_by: host` joins the incident of the sensor's host and user, as the built-in rules for decoy
files do, instead of the source address's.

Eight examples, one per kind of signal, are in
[`examples/detections/`](../examples/detections/).

## Fields

A field the observation does not have never holds: `credential.user: admin` does not match a connection that sent
no sign-in. Text values are compared without regard to case.

| Field | What it reads |
|---|---|
| `protocol` | The listener's protocol: http, tcp, smb, rdp, ldap, mssql, mysql, redis, ftp, telnet, ssh... |
| `listener` | The listener id in the sensor's plan |
| `action` | What the client did: GET, connect, auth, command, query, open, probe... |
| `outcome` | What the decoy answered: served, denied, refused, accepted, seen... |
| `placement` | The decoy file or placement id |
| `audience` | The placement's audience: restricted or public |
| `peer` | The source address (use |cidr) |
| `peer_topology` | How the source reached the sensor: direct, proxied, unknown |
| `actor.user` | The local user who touched a decoy file |
| `actor.process` | The process that touched a decoy file |
| `http.method` | The HTTP method of a request to a web decoy |
| `http.path` | The path of a request that matched no placement |
| `http.user_agent` | The User-Agent header |
| `credential.method` | How a sign-in was tried: basic, form, ntlm, ftp, ldap-simple, mysql... |
| `credential.user` | The user name tried |
| `credential.domain` | The domain of an NTLM sign-in |
| `credential.workstation` | The workstation of an NTLM sign-in |
| `credential.match` | What a tried password matched: a breadcrumb or honey label (empty when none) |
| `credential.common` | Whether the password is a common one (true or false) |
| `tool` | The tool the client fingerprint names: impacket, NetExec, Hydra, nmap... |
| `session.commands` | The commands typed in a research session (a list) |
| `session.exploit` | The exploit a research session was recognised as |
| `payload.type` | The type of a payload the source served: elf, pe, script... |
| `source.country` | The source's country (ISO code) |
| `source.asn` | The source's autonomous system number |
| `source.category` | tor-exit, hosting, other or internal |
| `source.listed` | Whether an open blocklist lists the source (true or false) |
| `source.internal` | Whether the source is an internal address (true or false) |

`source.*` fields read the source's [enrichment](enrichment.md) profile. A detection that uses one waits up to a
minute for the enrich worker to profile a new address, then runs without it (and the field does not hold).

## Values and modifiers

`field: value` holds when the field equals the value; `field: [a, b]` when it equals any of them. A modifier
after `|` changes the comparison:

| Modifier | Holds when the field | Example |
|---|---|---|
| (none) | equals a value | `protocol: [smb, rdp]` |
| `\|in` | equals any value (the same as a list without a modifier) | `credential.user\|in: [admin, root]` |
| `\|contains` | contains a value | `tool\|contains: impacket` |
| `\|startswith` | starts with a value | `http.path\|startswith: /.git` |
| `\|endswith` | ends with a value | `actor.process\|endswith: [powershell.exe, wscript.exe]` |
| `\|cidr` | is an address in a network | `peer\|cidr: [10.0.0.0/8, "2001:db8::/32"]` |
| `\|re` | matches a regular expression (Python syntax, case-insensitive, searched anywhere) | `http.path\|re: '^/(\.env\|wp-login\.php)'` |
| `\|gte`, `\|lte` | is at least, at most a number (`source.asn` only) | `source.asn\|gte: 64512` |

`credential.common`, `source.listed` and `source.internal` take `true` or `false`. A field that holds a list
(`session.commands`) holds when any of its items does.

### Regular expressions

A pattern is at most 200 characters and runs on at most the first 1,024 characters of a value. So that no pattern
can take exponential time, the validator reads the pattern's own parse and refuses:

- a repeat (`*`, `+`, `{2,}`) of a group that itself repeats or alternates, such as `(a+)+` or `(a|aa)*`;
- back-references such as `\1`;
- more than three unbounded repeats in one pattern.

In the worker every match also runs under a 50 ms budget. A detection whose pattern runs out of time three times is
turned off, with the reason on its page and an audit entry; turning it on again clears the count.

## Thresholds

A threshold always counts one client's hits: what happens at another neither raises this one's alert nor uses it up. It weighs up to the newest 20,000 observations of its group in the window.

Without a threshold a detection raises a finding on every observation it matches. With one:

```yaml
threshold: {count: 5, within: 10m, by: peer}
```

it raises one finding when the `count`-th match within `within` (`30s`, `10m`, `2h`, `1d`; at most 7 days)
arrives for one group, then stays quiet for that group until a window passes with no finding. `by` is `peer`
(the source address, the default), `site` or `client`. Matches are counted on the observations' own clock.

## What a match raises

The finding is stored on a derived observation of the same sensor, source and time, marked `provenance:
detection` and pointing back to the observation that matched (`detail.detection`). Each detection raises at most
one finding per observation, however many workers run. Derived observations are not counted as hits on the
dashboard, the source pages, reports or usage, and they keep no copy of an encrypted research password.

Observations an [automation exception](configuration.md) covers are skipped, as they are for built-in rules.

## Backtests

**Run backtest** in the editor, or `POST /api/v1/detections/test`, replays the YAML over the last 7, 30 or 90 days
of the clients you may see: the newest 50,000 observations, for at most 20 seconds. It reports how many matched
and how many findings would have been raised, with a threshold applied as the worker applies it, and lists the
latest 50. Nothing is stored. Backtest before turning on a detection that matches broadly.

## Detections as code

Keep detections in a repository, one file per detection (`*.yaml` or `*.yml`):

```sh
# In CI: needs no configuration and no database. Exits 1 and names file:line of each problem.
deceptionfield detections validate detections/

# On the manager host: create and update the file-managed detections from the folder.
deceptionfield --config /srv/deceptionfield/config/manager.toml detections sync detections/
# ... and remove file-managed detections whose file is gone.
deceptionfield --config ... detections sync detections/ --prune

# Write every detection (from the console too) to a folder, to move them into a repository.
deceptionfield --config ... detections export detections/
```

`sync` changes nothing when any file is invalid. A synced detection is read-only in the console (change the
file and sync again), though it can still be turned on and off there; `sync` keeps that state. Console and file
detections share one id space: syncing a file whose id a console detection uses takes it over.

## Who can do what

| | MSSP admin | MSSP analyst | Client and site roles |
|---|---|---|---|
| See detections, check and backtest YAML | Yes | Yes | No (404) |
| Create, change, turn on and off, delete | Yes | No (403) | No (404) |

Every change is audited (`detection-saved`, `detection-enabled`, `detection-disabled`, `detection-removed`).
Findings a deleted detection raised stay, with their title and reason. The routes are in the
[API reference](api.md).

## Not included

Sigma rules are not imported: Sigma log sources (Windows events, proxy logs) do not map to what decoys see.
The syntax borrows Sigma's `field|modifier` shape so it reads familiarly. Detections run on observations
only; they do not see a client's own logs.
