# Breadcrumbs

A breadcrumb is a credential file planted on a client's endpoints that leads an intruder to one of your protocol decoys. Intruders and their tools (Snaffler, LaZagne, credential stealers) look for exactly these files: a FileZilla site list, a MySQL options file, a CIFS credentials file, git's stored credentials, an application's environment file. The file names a decoy and an account, and holds a password that exists nowhere else.

When that password reaches a decoy, the finding is **`breadcrumb-followed`** (critical, ATT&CK T1552.001 and T1021). Every agent's copy of a breadcrumb has its own password, so the finding also names the host the file was read on: that host is compromised.

## Kinds

| Kind | File | Leads to | Default port | Default user |
|---|---|---|---|---|
| `filezilla` | `sitemanager.xml` (the password in base64, as FileZilla keeps it) | an FTP decoy | 21 | `svc-ftp-backup` |
| `mysql` | `my.cnf` | a MySQL decoy | 3306 | `app_reporting` |
| `smb` | `backup-share.cred` (a `mount.cifs` credentials file) | an SMB decoy | 445 | `svc-backup` |
| `git` | `git-credentials` | an HTTP decoy (Basic authentication) | 80 (443: `https://`) | `deploy-bot` |
| `redis` | `app.env` with a `REDIS_URL` | a Redis decoy | 6379 | none |

The target is the host name or IPv4 address of a sensor or agent that serves that protocol decoy, as the endpoints reach it. Add the decoy first: see [Protocol decoys](protocol-decoys.md).

## Add one

On the client page, **Breadcrumbs** asks for the kind, the target and, optionally, the port, the user and the folder (`documents`, the default, or `shared`). Or:

```sh
curl -X POST https://df.example.com/api/v1/clients/acme/breadcrumbs \
  -H 'Authorization: Bearer dft_...' -H 'Content-Type: application/json' \
  -d '{"kind": "mysql", "target": "10.20.0.5"}'
```

It becomes an endpoint item of the client's decoy plan and is placed at once on every agent that already places the plan's files; the others get it with the plan. Removing it takes it off every agent.

## How the password works

The plan item's text has `@@BREADCRUMB_PASSWORD@@` where the password goes. When the manager builds an agent's manifest, it puts in that agent's own password: 16 characters derived from the manager's secret, the client, the breadcrumb and the agent. No password is stored anywhere; the manager derives them again when it needs to check one.

A sign-in on a decoy is checked against every breadcrumb password of the client's agents, whatever the protocol sends:

- **in clear** (FTP, Redis, HTTP Basic, LDAP simple bind, SQL Server), by the password itself, or by its digest from a sensor at standard capture;
- **as a challenge-response** (SMB and every NTLM sign-in, MySQL), by computing the expected answer for each candidate password. The challenge and the response are then dropped, as for every challenge-response.

The evidence names the breadcrumb, its file, and the host whose copy was used.

## Limits

- The files go in the agent's decoy file folders (`documents`: `C:\Users\Public\Documents`, `/srv/share`, `/Users/Shared`; or the configured shared folder). Placement in each user's profile, appending to existing files (`~/.ssh/config`, shell history) and registry entries (PuTTY, WinSCP, RDP) are not in this release: they change files and keys users own.
- An agent that retired keeps its breadcrumb passwords valid, so a file copied before it retired still matches.
