# Research capture

A decoy can stop at the sign-in, or it can let the intruder in and watch. Research capture is the second: it keeps what a security researcher wants from a decoy (the passwords tried, the commands run, the files asked for) without keeping anything that would turn the manager into a store of crackable passwords.

## Capture levels

| Level | What protocol decoys keep |
|---|---|
| `research` (the default) | Everything `standard` keeps, and: the cleartext of a password whose protocol sends it in clear, encrypted at once; the session of a decoy that lets the client in (Telnet's fake shell, FTP, Redis, MySQL): its commands, the URLs it asked to fetch, the files it named, and the attack those commands are |
| `standard` | Who signed in (user, domain, workstation), the password's length, keyed fingerprint and shape, what the protocol says of the client and a client fingerprint |

Both levels test a challenge-response (NTLM, MySQL, VNC) against the client's planted passwords and keep only a keyed fingerprint of it. Neither ever stores the response or the challenge: see [Protocol decoys](protocol-decoys.md#what-is-kept-of-a-password).

The manager tells each sensor its level in every sync answer. A sensor at `standard` sends no cleartext and no session; if one does, the manager drops it.

## Setting the level

The host configuration sets the default for every sensor:

```toml
[capture]
default = "standard"   # or "research", the default when this is absent
```

A sensor's own setting (`Sensor.capture`, null by default) wins over the host default. An upgrade from 0.2.3 leaves every sensor's own setting null, so every sensor follows the host default, which is `research` unless the host configuration says otherwise.

## Where the cleartext goes

A cleartext password is encrypted by the manager before it is stored, with a key derived from the manager's secret (`SECRET_KEY`), which is in a file on the host and in no database row, backup, record, notice or export. The evidence says that one is held (`cleartext_held`); nothing returns it but the audited reveal. A manager whose secret changes can no longer read the ciphertexts it holds.

Session commands are redacted the way excerpts are (an `AUTH` or `PASS` line keeps its verb only), so a password reaches the manager only in the credential, where it is encrypted.

## Decoys never reach out

A decoy that lets a client in never connects anywhere on its behalf: a fake shell's `wget` and `curl` print a time-out and record the URL, Redis `SLAVEOF` records the master it was pointed at, and nothing is fetched, written or loaded.

## Privacy

Research capture keeps passwords people typed, and a person who mistypes into a decoy may type a real one. An MSSP should say in its agreement with each client that decoys capture sign-in attempts, and set `[capture] default = "standard"` (or a sensor's own level) where a client or a jurisdiction asks for it.
