# Research capture

A decoy can stop at the sign-in, or it can let the intruder in and watch. Research capture is the second: it keeps what a security researcher wants from a decoy (the passwords tried, the commands run, the files asked for) without keeping anything that would turn the manager into a store of crackable passwords.

## Capture levels

| Level | What protocol decoys keep |
|---|---|
| `research` (the default) | Everything `standard` keeps, and: the cleartext of a password whose protocol sends it in clear, encrypted at once; the session of a decoy that lets the client in ([who that is](trails.md#who-is-let-in); Telnet's fake shell, FTP, Redis, MySQL, SSH through Cowrie): its commands, the URLs it asked to fetch, the files it named, and the attack those commands are |
| `standard` | Who signed in (user, domain, workstation), the password's length, keyed fingerprint and shape, what the protocol says of the client and a client fingerprint |

Both levels test a challenge-response (NTLM, MySQL, VNC) against the client's planted passwords and keep only a keyed fingerprint of it. Neither ever stores the response or the challenge: see [Protocol decoys](protocol-decoys.md#what-is-kept-of-a-password).

## SSH (Cowrie)

The Docker sensor relays an SSH decoy to Cowrie byte for byte, so it sees only the client's version line: the sign-in and the session are inside the encryption. Cowrie writes them to its JSON log on the `cowrie-log` volume, which the sensor reads (`cowrie_log = "/cowrie-log/cowrie.json"` in `sensor.toml`). Cowrie names each connection by the port the sensor connected from, so the sensor matches a session to its relay exactly. An SSH observation then carries:

- the sign-in as the credential (`ssh`): the accepted one, or the last one tried;
- as facts: how many sign-ins were tried, whether one was let in, how many commands were typed, and the client's HASSH, which is also its client fingerprint;
- with research capture, the password (encrypted by the manager) and the session: the commands (redacted), the URLs in them, and whether the client was let in.

`deploy/userdb.txt` lets a client in as `root` with any password but `root` and `123456`, so a bot shows what it came to do. Cowrie's shell is emulated and its network has no route out: a `wget` in it fails, and the URL is what is kept.

The manager tells each sensor its level in every sync answer. A sensor at `standard` sends no cleartext and no session; if one does, the manager drops it.

## The fake shell (Telnet)

It reads a line as a shell does: quotes, pipes, redirections, `&&` and `||`, variables, `$(...)` and `sh -c`. About 150 commands answer, among them the filters scripts use (`grep`, `cut`, `awk '{print $1}'`, `sort`, `wc`), and what a session writes to a file is there until the connection ends. The host's cores, memory, disk, addresses and processes are the persona's, and so are the notes, scripts, history and settings people left on it: no two decoys hold the same. The URL of every download is kept however it is written, in quotes, through `busybox`, inside `sh -c` or without `http://`.

It runs no program and opens no connection; a line ends after 200 commands and a session may write 64 KB.

## Setting the level

**Settings, Capture and research, What decoys keep** sets the default for every sensor, or `manager.toml` does:

```toml
[capture]
default = "standard"   # or "research", the default when this is absent
```

A sensor's own setting (`Sensor.capture`, null by default) wins over the host default. An MSSP admin sets it on the client page under **What decoys capture**, or with `PUT /api/v1/sensors/{name}/capture` (`{"capture": "standard"}`, or null to follow the host default); each change is in the audit log as `sensor.capture`, and the sensor applies it at its next sync. An upgrade from 0.2.3 leaves every sensor's own setting null, so every sensor follows the host default, which is `research` unless the setting says otherwise.

## Where the cleartext goes

A cleartext password is encrypted by the manager before it is stored, with a key derived from the manager's secret (`SECRET_KEY`), which is in a file on the host and in no database row, record, notice or export. The [backup service](backups.md)'s archives hold that file next to the database, so they can read every cleartext: keep them as safe as the host. The evidence says that one is held (`cleartext_held`); nothing returns it but the audited reveal: **Reveal password** in a finding's evidence, or `POST /api/v1/findings/{id}/reveal-password`, for an MSSP admin only, each recorded as `finding.reveal-password`. A client's own users never see it. A manager whose secret changes can no longer read the ciphertexts it holds.

## Retention

The delivery worker drops the cleartext and the session of every observation older than **Research retention** (Settings, Capture and research; `[research] retention_days`, 30 days by default), once a minute, 500 at a time:

```toml
[research]
retention_days = 30
```

The rest of the observation (the user name, the password's fingerprint and shape, the client fingerprint) stays for as long as the observation does.

## Export

`deceptionfield research export` writes what decoys learned, one row per sign-in or session, as JSON lines (the default) or CSV:

```sh
deceptionfield research export --client acme --since 2026-12-01 --format csv --out research.csv
```

A row has the time, client, site, sensor, protocol, source address, rule, sign-in method, user name, domain, workstation, the password's length, fingerprint and mask, whether it is a common password, a planted password it matched, the client tool, and the session's commands, URLs, files and attack. `--passwords` adds the decrypted cleartext; the command runs with the manager's own secret, so only someone with the host can run it. `--out FILE` writes a file readable by its owner only.

Session commands are redacted the way excerpts are (an `AUTH` or `PASS` line keeps its verb only), so a password reaches the manager only in the credential, where it is encrypted.

## Files written to the SMB decoy

Under research capture, an agent's SMB decoy lets a client that signs in as a guest connect to a share and write files to it (any share but `IPC$`), as ransomware and worms do when they find an open share. It keeps each file in memory until the client closes it and sends it to the manager, which keeps it as a payload exactly as [payload fetching](payload-fetching.md) keeps what it retrieves: gzipped on the manager's disk, never run, unpacked or rendered. The file raises `payload-retrieved` on the source's incident, and the evidence shows its SHA-256, size and the share and name it was written to ("Written to the decoy share").

- **Research capture only.** At `standard` the decoy refuses every share, as before. It needs no setting of its own.
- **Bounded.** A file larger than 10 MB fails as a full disk. The agent holds at most 64 MB of written files at once and queues at most 32 MB for the manager; past that, files are dropped. The manager keeps at most 50 files per sensor per day, those still arriving included.
- **Sent in parts.** The agent sends a file to `POST /wire/uploads/` in gzipped parts of 256 KB with the whole file's SHA-256, and the manager puts it together and checks it. Parts of a file that never completes are dropped after a day, or sooner: of one sensor at most 8 unfinished files and 32 MB are held, and the one that waited longest makes room.
- **Nothing leaves the decoy.** The share lists no files, a read returns nothing, and nothing written is ever run or opened on the agent's host.
- **SMB 2.1 at most** while this is on, and guest sign-in only: Windows 10 and later refuse insecure guest sign-ins by default, so this catches tools (Samba's `smbclient`, impacket, worms) more than people at Windows Explorer.

## Replies by a self-hosted model

On a research deployment, with a self-hosted AI provider set, Telnet's shell, the HTTP decoy, the POP3 mailbox and the AI decoys answer what their script cannot with text the model writes, so an intruder keeps going. At `standard` they stay scripted. See [Decoy replies](llm-replies.md).

## Decoys never reach out

A decoy that lets a client in never connects anywhere on its behalf: a fake shell's `wget` and `curl` say that the network cannot be reached and record the URL, Redis `SLAVEOF` records the master it was pointed at, and nothing written to a decoy is run or loaded. With `[fetch] enabled`, the fetch worker fetches those URLs through Tor, so the intruder's server never sees this network's address: see [Payload fetching](payload-fetching.md).

## Privacy

Research capture keeps passwords people typed, and a person who mistypes into a decoy may type a real one. An MSSP should say in its agreement with each client that decoys capture sign-in attempts, and set **What decoys keep** to `standard` (Settings, Capture and research, or `[capture] default`; or a sensor's own level) where a client or a jurisdiction asks for it.
