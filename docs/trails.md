# Trails: one decoy leads to the next

An intruder who gets into a decoy looks around in it. What they find there leads on: a note with a sign-in, a script that runs from cron, a line in a shell history, a row of an application's settings. Each names another decoy of the same site, with a user name and a password that exists nowhere else.

When that password is used, two things are certain. The intruder read the first decoy, and understood what they read. A scanner does not do that. People do, and so do programs that plan an attack by themselves.

The finding is **`breadcrumb-followed`** (critical), and its title says where the password was read: *Planted credential used on a decoy (read in the decoy shell on app-01)*. What to do is different from a password stolen from a real machine: no host was read, so nobody is sent to look for one.

## Where something lies, and where it leads

| Decoy | What lies in it |
|---|---|
| `telnet`, `ssh` | A note in the home folder, a script with its cron entry, a line in the shell history |
| `mysql`, `postgres` | Rows in the application's settings table |
| `mongodb` | Documents in a `connections` collection |
| `redis` | Keys that start with `config:` |
| `docker-api` | The environment of one container |
| `http`, `https` | A file in the first folder, for a client with the [intranet without an end](ai-attackers.md#the-intranet-without-an-end) |

A lead goes to an `ssh`, `mysql`, `postgres`, `redis`, `ftp`, `telnet` or `smb` decoy. Each place leads to up to three, to other machines first and to another decoy of its own machine last. It keeps leading to the same ones for as long as they serve.

- **Only to decoys.** A lead never names a real machine, another site or another client. It goes to an address the manager knows a decoy at, and only to a private one; on its own machine it says `127.0.0.1`.
- **Two decoys at least.** With one decoy at a site there is nowhere to lead.
- **Research capture** has to be on for a decoy to show anything ([Research capture](research.md)). With `standard` capture nobody gets in, so nobody finds a lead.
- It takes agents of 0.2.8 or later. The Docker sensor's decoys hold no leads and are led to by none.

## Who is let in

A decoy with research capture used to let everybody in with any password. Trying a nonsense password is the first thing a tool does that looks for decoys. Now a decoy opens to:

1. **a planted password** that leads to it, always. That also holds for the passwords of [breadcrumbs](breadcrumbs.md) that lead to this kind of decoy;
2. **a password people choose**, such as `admin123`, `Summer2024!` or none at all: for the first account or two that a visitor guesses. From then on that account has that password and no other.

Anything else is refused as the real service refuses it, and is on record as before. Over SSH only the first opens, and only while trails are on; whoever guesses is refused, as in earlier versions. An SSH sign-in with a planted password gets a shell that runs nothing and reaches nobody: [Protocol decoys](protocol-decoys.md#ssh).

MySQL clients that send only a scrambled password are let in: nobody at the decoy can tell whether it is the right one. The manager can, and raises the finding.

## Switch it on

- **Clients added with 0.2.8 or later have trails from the start.**
- **Clients from before have none until you switch them on**, because trails change what their decoys hold: `PUT /api/v1/clients/{slug}/deception` with `{"trails": true}`, as the MSSP admin or the client's admin. It is in the audit log as `client.trails.on`.

`GET /api/v1/clients/{slug}/deception` lists where the trails lead now, decoy by decoy, and never a password. After trails are switched off nothing is laid any more; a password somebody read before is still recognised.

## What an agent knows

An agent gets the passwords that lie in its own decoys, because it has to show them. Of those that open its decoys it gets only fingerprints, made with a salt of its own. Whoever takes over one machine cannot read from it what lies on another.

Passwords are not stored. The manager derives each from its secret, the client, the decoy it lies in and its number there.

## Limits

- **A trail ends** when the intruder has been to every decoy it names.
- **Behind a proxy** or a load balancer that hides who connects, set the listener's `peer_topology` to `intermediary`. All its visitors have one address then, so the decoy keeps nothing between connections; otherwise one visitor would see what another left.
- The source is open. Somebody who has read it can guess that a note is bait. They still cannot tell which password is, without using it.
