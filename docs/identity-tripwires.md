# Identity tripwires

An identity tripwire is a honey account: a user nobody uses, in Microsoft Entra ID or in Active Directory. Any sign-in attempt on it, successful or not, is somebody trying credentials they should not have. For an AD account with a service principal name, a Kerberos service ticket request is the mark of Kerberoasting.

| Kind | `match` | How hits arrive | Rule |
|---|---|---|---|
| `entra_user` | The user principal name | An Azure [cloud connector](cloud-tripwires.md#azure) reads the sign-in log | `honey-identity-signin` (high, ATT&CK T1078, T1110) |
| `ad_user` | The account as `DOMAIN\name` | A forwarder on each domain controller posts Security events to the manager | `honey-identity-signin`, and `kerberoast-lure` (high, T1558.003) for event 4769 |

Create the token in the console's tokens page or with the [API](api.md#canary-tokens). A `match` is compared without regard to case and can belong to one token only.

## Entra ID

Create a cloud-only user with a plausible name, no licence, no roles and no group memberships. Give it a long random password, or a password you then plant as bait: pass it as the token's `secret` and the lure shows the pair. A honey user's password is bait like a honey key's secret (see [the honey secret is bait](cloud-tripwires.md#the-honey-secret-is-bait)); the account must open nothing, so keep it out of every group and application, and consider a Conditional Access policy that blocks it outright. A blocked sign-in is still logged and still a hit.

Hits are read by an Azure connector with the Graph application permission `AuditLog.Read.All`; its config block and states are in [Cloud tripwires](cloud-tripwires.md#azure). Entra writes a sign-in to the log a few minutes after it happens. A hit records the application and client the sign-in used, the address Entra saw and the error code of a failed attempt.

## Active Directory

An `ad_user` token comes with a kit of two PowerShell scripts, filled in for the token: the console offers them on the token, and the API serves them at `GET /api/v1/canaries/{token_id}/kit`.

1. **`deceptionfield-ad-honey-account.ps1`**: run once as a domain administrator, on a domain controller or a host with the ActiveDirectory module. It creates the user with a 68-character random password that is never shown or stored, sets a service principal name on it (default `MSSQLSvc/sql-archive01:1433`; choose one that fits your naming with `?spn=`), and adds an audit rule for reads of the object. Run again, it changes nothing that is already there. It touches no other object. Leave the account out of every group.
2. **`deceptionfield-ad-forwarder-install.ps1`**: run as an administrator on every domain controller. It writes the forwarder under `%ProgramData%\Deceptionfield\ad-forwarder` (readable by SYSTEM and Administrators only) and registers the scheduled task `Deceptionfield AD Forwarder`, which runs every minute as SYSTEM. This script holds the token's signing key: store it as you would the key.

The forwarder reads the Security log from where it last stopped and posts each of these events that names the honey account:

| Event | Meaning |
|---|---|
| 4768 | A Kerberos ticket-granting ticket was requested |
| 4769 | A Kerberos service ticket was requested for the account's service principal name (`kerberoast-lure`) |
| 4771 | Kerberos pre-authentication failed |
| 4625 | A logon failed |
| 4776 | NTLM credential validation was attempted |

The domain controllers must audit these: "Audit Kerberos Authentication Service", "Audit Kerberos Service Ticket Operations", "Audit Credential Validation" and "Audit Logon", success and failure, in the Default Domain Controllers Policy's advanced audit settings.

A post that fails stops the run, and the next run starts from the same event, so an outage delays events and loses none while the Security log still holds them. On its first run the forwarder starts from the newest event and does not replay the log.

### The ingest route

`POST /t/<ident>/event` on the manager, where `<ident>` is the token's. It serves the kit's forwarder and any other log forwarder you write.

- Body: JSON `{event_id, time, source, user}` and optionally `event`. `event_id` identifies the event for good (the kit sends `<computer>:<record id>`) and is 1 to 200 characters; `time` is RFC 3339; `source` is the caller's address as the log has it (anything that is not an address is recorded as unknown); `user` is the account; `event` is the Windows event id. At most 4096 bytes.
- Headers: `X-DF-Timestamp` (Unix seconds) and `X-DF-Signature`, `v1=` followed by the hex HMAC-SHA256 of `<timestamp>.` and the raw body, keyed with the token's `key`. This is the signature of the [webhook channel](notifications.md), in the other direction.
- `204` once the event is recorded. An event id the token has already counted, and any event for a disabled token, also answer `204` and record nothing, so a forwarder can always retry.
- `404`, the same page an unknown canary URL gets, for a missing or wrong signature, a timestamp more than 300 seconds from the manager's clock, a body over the limit, or an ident that is not such a token. The route does not say which.
- `400` for a correctly signed body that is not an event.

The token's `lure` holds the `key` and the `ingest_url`. Only client admins and MSSP admins can read them. Somebody who has the key can raise false hits on that one token and nothing more.

## Coverage

The client's coverage map gains an `identity` surface when its profile names a directory or it has an identity token. It is `protected` with an active AD account token (its events are posted, so there is no connector to wait for) or an active Entra user token whose Azure connector is `ok`; `degraded` when there are only Entra tokens and no working connector; `unprotected` with none. The manager cannot see whether a forwarder is installed and running: test it by requesting a ticket for the honey account's service principal name and waiting for the finding.

## What was tested

The ingest route, its signature check and its replay handling are tested here. The Entra reader ran only against a local fake of Graph. The PowerShell scripts are generated, parsed and linted with PSScriptAnalyzer; **they have never been run against a real Active Directory from this repository**. Run them in a lab domain first, and check that a ticket request for the honey account raises a finding before relying on them.
