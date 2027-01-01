# A second admin approves

One stolen MSSP admin account can do a lot. With **Settings, Approvals, A second admin approves** switched on, it cannot do these alone:

| Action | Why it is on the list |
|---|---|
| Show a captured password, download a packet capture or read its transcript | They can hold a client's real passwords |
| Change where agents, the sensor image or version news come from | Whoever controls the source controls what is installed next |
| Switch automatic agent updates on, shorten the wait between the first agents and the rest, or **Update everyone now** | It reaches every machine |
| Change single sign-on | It says who is whom |
| Change or remove the backup certificate, or who may open the console | It opens a door that was closed |
| Change the public address, the allowed host names or the trusted proxies | New agents enrol at the public address, and a trusted proxy may say which address somebody comes from |
| Clear another MSSP admin's second factor, also while that account is off, or turn an MSSP admin's account back on | It is a way into a second account |
| Turn another MSSP admin's account off | Otherwise one stolen session could leave nobody to stop it |
| Switch this off again, or [what makes it quieter](#what-makes-it-quieter) | Otherwise it would be the first thing to go |

Stopping updates needs nobody. Making an MSSP admin is not listed because the console cannot do it: only `deceptionfield grant` on the host can.

## What makes it quieter

The first thing somebody with a stolen account does is to silence the alarm. So each of these is told to the organization's chat, email, webhook and [record](monitoring.md#health-records) destinations at once, by name: *boss marked 10.1.2.3 as expected on every site of Acme for 30d*.

- a source is marked as expected
- a destination is switched off or changed: also told to that destination as it was, as the last it hears
- it is changed where notices about a client go
- an agent is retired
- decoys or bait files are taken off an agent, whatever did it: a plan that was applied, a rollback, another group

**No setting turns this off**, not even *Health notices go to: off*. Without any destination there is nobody to tell, and the [audit log](notifications.md#the-audit-log-in-your-siem) has it in any case. What is done to many agents in one go is said once.

With **Also for what makes the deception quieter** (`approvals.quieting`), a second admin has to agree first as well. It is off by default, because these are daily work. An agent whose [credential is used in two places](agent.md#one-credential-one-machine) can always be retired by one person.

## How it goes

1. You do it as always. The console answers that another MSSP admin has to approve it first, and gives the request a number, wherever you did it: in Settings, or at a password or packet capture on an incident.
2. The other admins see **1 to approve** in the header of every page, within a minute. One of them opens it (**Settings, Approvals**), reads what is asked and by whom, and approves or refuses it. Each setting is shown as it is now and as it would be: for single sign-on every field that changes, for a certificate its SHA-256 fingerprint, for a list the whole list with what is new first. A secret is only ever *set* or *changed*. That needs their own second factor from the last 15 minutes. Talk to each other: an approval given without asking protects nothing.
3. You do it again within an hour. It works once, for exactly what was asked: another value is another request.

A request waits for a day. Asking, approving, refusing and using it are all in the audit log (`approval.ask`, `approval.approve`, `approval.refuse`, `approval.use`), with what would change. A value that could not be saved is refused at once, and nobody is asked.

It can be switched on only while there are two active MSSP admins. **If another admin's account is stolen**, you cannot turn it off alone here: on the host, `passwd` and `mfa-reset` give it a new password and end its sessions at once ([Signing in](sign-in.md#managing-factors)). If the other one is gone for good, set `second_admin = false` under `[approvals]` in `manager.toml` and restart: whoever can edit that file has the whole manager anyway.

In the API, a refused action answers 409 with `{"code": "approval_required", "approval": 12}`; `GET /api/v1/approvals` lists requests, each with its `changes` (`{field, before, after}`), `GET /api/v1/approvals/waiting` counts those you could answer, and `POST /api/v1/approvals/{id}/approve` or `/refuse` answers one.
