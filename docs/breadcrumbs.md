# Breadcrumbs

A breadcrumb is a credential file planted on a client's endpoints that leads an intruder to one of your protocol decoys. Intruders and their tools (Snaffler, LaZagne, credential stealers) look for exactly these files: a FileZilla site list, a MySQL options file, a CIFS credentials file, git's stored credentials, an application's environment file. The file names a decoy and an account, and holds a password that exists nowhere else.

When that password reaches a decoy, the finding is **`breadcrumb-followed`** (critical, ATT&CK T1552.001 and T1021). Every agent's copy of a breadcrumb has its own password, so the finding also names the host the file was read on: that host is compromised.

A password can also lie in a decoy and lead to the next one: see [Trails](trails.md).

## Kinds

| Kind | File | Leads to | Default port | Default user |
|---|---|---|---|---|
| `filezilla` | `sitemanager.xml` (the password in base64, as FileZilla keeps it) | an FTP decoy | 21 | `svc-ftp-backup` |
| `mysql` | `my.cnf` | a MySQL decoy | 3306 | `app_reporting` |
| `smb` | `backup-share.cred` (a `mount.cifs` credentials file) | an SMB decoy | 445 | `svc-backup` |
| `git` | `git-credentials` | an HTTP decoy (Basic authentication) | 80 (443: `https://`) | `deploy-bot` |
| `redis` | `app.env` with a `REDIS_URL` | a Redis decoy | 6379 | none |
| `rdp` | `jump-host.rdp` (a Remote Desktop connection file) | an RDP decoy | 3389 | `svc-jump` |

These kinds change what users already have, in each user's profile, rather than adding a file to a decoy folder:

| Kind | What the agent adds | Leads to | Default port | Default user |
|---|---|---|---|---|
| `ssh-config` | a `Host` entry appended to `~/.ssh/config` | an SSH decoy | 22 | `deploy` |
| `history` | two or three command lines appended to bash, zsh and PowerShell (PSReadLine) history | the decoy named by `via`: `ssh` (default), `mysql`, `smb`, `ftp` or `redis` | the protocol's | the protocol's |
| `putty` | a PuTTY saved session (`HKCU\Software\SimonTatham\PuTTY\Sessions`) | an SSH decoy | 22 | `deploy` |
| `winscp` | a WinSCP saved session with its stored password (`HKCU\Software\Martin Prikryl\WinSCP 2\Sessions`) | an SSH (SFTP) decoy | 22 | `deploy` |

The target is the host name or IPv4 address of a sensor or agent that serves that protocol decoy, as the endpoints reach it. Add the decoy first: see [Protocol decoys](protocol-decoys.md). An agent serves every one of them, [SSH](protocol-decoys.md#ssh) included.

## Add one

On the client page, **Breadcrumbs** asks for the kind, the target and, optionally, the port, the user and the folder (`documents`, the default, or `shared`). Or:

```sh
curl -X POST https://df.example.com/api/v1/clients/acme/breadcrumbs \
  -H 'Authorization: Bearer dft_...' -H 'Content-Type: application/json' \
  -d '{"kind": "mysql", "target": "10.20.0.5"}'
```

It becomes an endpoint item of the client's decoy plan and is placed at once on every agent that already places the plan's files; the others get it with the plan. Removing it takes it off every agent.

### On which agents, in whose profiles

**Goes on** picks every agent (the default), agents by name, or the agents of a group (set in the client's **Agents** table, or with the enrolment token). `"sensors": ["web-02"]` or `"groups": ["databases"]` in the API. **Change** on the breadcrumb's row moves it later: agents it leaves take it off, agents it gains get it, and the others are not touched. An agent that enrols later gets only what goes on it.

For the kinds that change users' profiles, **In the profiles of** names the accounts it goes to, or those it skips: `"accounts": {"only": ["svc-backup"]}` or `{"skip": ["root", "j.doe"]}`. Names compare without case. Taking an account off the list restores its files byte for byte. An agent older than 0.2.4 cannot tell accounts apart, so it is not sent such a breadcrumb at all, rather than putting it in everyone's profile.

For `history`, `via` picks what the lines sign in to (`"via": "mysql"`); the target is then a decoy of that protocol.

## Profile edits

The `ssh-config`, `history`, `putty` and `winscp` kinds go to an agent that says it makes them (capability `profile-edit`; `profile-registry` as well for PuTTY and WinSCP, Windows only). Any other agent is not sent them. The agent makes them in every user profile on the host:

- **Linux:** `root` and every account with a UID from 1000 to 65533, a login shell and a home folder that exists. **macOS:** the folders under `/Users` other than `Shared`, `Guest` and hidden ones. **Windows:** every domain or local account profile (`S-1-5-21-...`).
- `~/.ssh/config` is written only where `~/.ssh` exists, and history only to history files that exist: a profile without them is left alone. zsh lines carry zsh's timestamps when the file uses them; PSReadLine lines end in CRLF.
- PuTTY and WinSCP sessions go in the hives of users who are signed in (Windows loads a user's hive only then). The agent creates only the keys that are missing, so an existing PuTTY or WinSCP setup keeps its own sessions.

On Linux an agent's service may not write in home folders unless it was installed with `DF_AGENT_PROFILES=1`; without it the agent does not offer these edits ([The Linux service](agent.md#the-linux-service)).

**Exactly reversible.** Before each change the agent records in its state folder what it is about to add: the bytes appended, whether it created the file, the registry keys it created. Withdrawing the breadcrumb, or uninstalling the agent, cuts exactly those bytes out again and deletes exactly those keys, so every file returns to what the user had, byte for byte, even if they wrote to it since. A file the agent created is deleted once it is empty again. A removal from a hive that is not loaded waits until that user signs in.

**Never outside the home folder.** The agent runs as root and a home folder is its user's, who can put a link in the place of any file there. So the agent reads, writes and removes only inside that folder, whatever the user swaps meanwhile, and only plain files that belong to them. In particular:

- **A link that stays in the same home folder is followed**, because many people keep their dotfiles in a folder of their own: `~/.ssh/config` that leads to `~/dotfiles/ssh/config` gets its entry there, and the link stays a link.
- **A link that leads out of the home folder is refused**, also when an administrator made it (dotfiles on a network share, say), and so is a file in the home folder that belongs to somebody else, a file above 64 MB, and on Windows a junction or a file with a second name (a hard link).
- **`~/.bash_history` that leads to `/dev/null`** is a shell without a history, and is left alone.

When nothing else could be placed, the breadcrumb's status says whose file it was and why: *alice: .ssh/config leads out of the home folder*. When it was placed in other profiles its state is **OK**, and the refusal is in the agent's log. Versions up to 0.2.5-hotfix followed such links. What they wrote is still taken back when the breadcrumb is withdrawn, outside the home folder only in a file that belongs to the user.

**No marker.** Nothing in a file or a key says where the entry came from: a comment would tell an intruder that the entry is bait. The agent's ledger is the record, and the console lists every breadcrumb of the plan.

The `ssh-config`, `putty` and `.rdp` breadcrumbs carry no password (those files do not keep one), so a sign-in through them is the decoy's own finding (`decoy-credential-tried`) rather than `breadcrumb-followed`. The `history` and `winscp` ones carry the host's own password, as the other kinds do.

## How the password works

The plan item's text has `@@BREADCRUMB_PASSWORD@@` where the password goes. When the manager builds an agent's manifest, it puts in that agent's own password: 16 characters derived from the manager's secret, the client, the breadcrumb and the agent. No password is stored anywhere; the manager derives them again when it needs to check one.

A sign-in on a decoy is checked against every breadcrumb password of the client's agents, whatever the protocol sends:

- **in clear** (FTP, Redis, HTTP Basic, LDAP simple bind, SQL Server), by the password itself, or by its digest from a sensor at standard capture;
- **as a challenge-response** (SMB and every NTLM sign-in, MySQL), by computing the expected answer for each candidate password. The challenge and the response are then dropped, as for every challenge-response.

The evidence names the breadcrumb, its file, and the host whose copy was used.

## Used at another client

A decoy knows the passwords planted for its own client. A thief does not care whose decoy they try a password on: a decoy on the internet, which belongs to none of your clients or to one of its own, may see a password read at any of them. From 0.2.5 an MSSP admin can turn on **Recognise passwords planted at any client** on that client's **Settings** tab. It is off by default.

A planted password used there then opens **two critical incidents** (`breadcrumb-followed`):

| Where | What it says |
|---|---|
| The client whose decoy was tried | *Planted at another client*, the source, and what the decoy saw |
| The client it was stolen from | *Stolen from HOST, used at another client*, the file and user name it was planted with, and the source |

Neither client sees the other's name, site, host or decoy, in the console, in records or in notices. Your own people see both: each incident links to the other. Tried again and again from one address, the same password opens one incident an hour for its owner, at most.

- **What the source typed is evidence.** If a thief types your client's Windows domain or a person's name at the other client's decoy, that client reads it there, as it always did.
- **A password sent in clear** (FTP, Telnet, a web form) is recognised whatever user name comes with it, if the manager made it up. A password you chose yourself for a honey account counts only with that account's name, and one of the 10,000 most common never counts.
- **A password that is not sent in clear** (SMB, RDP, MySQL, or any on a sensor with standard capture) is recognised with the user name it was planted with. That keeps a robot's thousands of guesses cheap, and a chance match from raising an alarm.
- Up to 5,000 passwords planted with the same user name are compared; the Settings tab says so when there are more. VNC has no user name and is not compared.
- A new breadcrumb is known there within a minute.

`GET` and `PUT /api/v1/clients/{slug}/any-bait` (`{"on": true}`) do the same.

## Limits

- The file kinds go in the agent's decoy file folders (`documents`: `C:\Users\Public\Documents`, `/srv/share`, `/Users/Shared`; or the configured shared folder). Only the profile edits above go in users' profiles.
- A profile edit is made once, in the profiles there are when it reaches the agent (and, for PuTTY and WinSCP, the users signed in then). A profile created later, or a user who signs in later, gets it when the breadcrumb is next changed or added again.
- If a user or a tool removes or rewrites the added lines (a shell that trims its history to its size limit), the agent does not add them again, and on withdrawal it leaves that file as it finds it.
- An agent that retired keeps its breadcrumb passwords valid, so a file copied before it retired still matches.
