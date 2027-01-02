<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-ember.svg">
    <img src="assets/lockup-ember-ink.svg" alt="Deceptionfield" width="420">
  </picture>
</p>

<h1 align="center">Give intruders something fake to steal</h1>

<p align="center">
  Deceptionfield fills your network with fake servers, files and passwords.<br>
  Nobody has a reason to touch them. When someone does, you get one clear incident:<br>
  what they touched, where from, and what to do next.
</p>

<p align="center">
  <strong>Open source. Self-hosted. For one team, or for an MSSP with many clients.</strong>
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/deceptionfield/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/deceptionfield"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Runs on Docker Compose" src="https://img.shields.io/badge/runs%20on-Docker%20Compose-2496ED">
  <img alt="Agent for Windows, Linux and macOS" src="https://img.shields.io/badge/agent-Windows%20%7C%20Linux%20%7C%20macOS-00ADD8">
</p>

**See it with demo data**, in about a minute on a fast connection. You need Linux with Docker and curl:

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.8-hf/install.sh \
  | DF_DEMO=1 sh
```

Open the address it prints, enter the code, and look around two demo clients. It listens on your own machine only, and [one command removes it](#will-it-get-in-the-way).

<p align="center">
  <a href="#watch-it-catch-someone">Watch it work</a> ·
  <a href="#a-trap-for-every-move">What it catches</a> ·
  <a href="#what-if-someone-breaks-into-deceptionfield">Its own security</a> ·
  <a href="#install-it-for-real">Install</a> ·
  <a href="#questions-people-ask-first">Questions</a> ·
  <a href="#documentation">Docs</a>
</p>

<a href="docs/screenshots/00-dashboard.png"><img src="docs/screenshots/00-dashboard.png" alt="The dashboard: incidents, hits on decoys and sources against the week before, and what the decoys raised over time by severity"></a>

## Watch it catch someone

### They steal a password

<img src="docs/screenshots/00-story.gif" alt="Three steps. One: on workstation fin-ws-07 someone reads a file with a user name and password that you planted. Two: from another address they use it with smbclient on a file server that is a decoy. Three: the console shows a critical incident, Planted credential used on a decoy, stolen from fin-ws-07, with what happened, how bad it is and what to do.">

Every machine gets its own copy of the bait, with a password that opens nothing real. So when one is used, you learn two things at once: someone is inside, and `fin-ws-07` is the machine to look at first. The console had the incident within four seconds.

### They get into a server

<img src="docs/screenshots/00-inside.gif" alt="Three steps. One: an intruder signed in over Telnet as root on app-01, a decoy, reads a note, looks for other servers, tries to download a program and adds a scheduled job. Two: the evidence in the console lists every command and both download addresses. Three: the console replays the whole session as the intruder saw it.">

There is no `app-01`. The agent makes it up: a Linux with its own notes, history and files, different on every decoy, where [about 150 commands](docs/research.md#the-fake-shell-telnet) answer and nothing is ever run. While they work, you read along.

We played the intruder both times. The agent, the answers and the incidents are real.

## A trap for every move

| When an intruder | They meet | And you know |
|---|---|---|
| **searches a machine for passwords** | [Planted ones](docs/breadcrumbs.md), 10 kinds: saved sessions, `.rdp` files, SSH settings, shell history | Which machine they were on, as soon as one is used |
| **opens or encrypts files** | [Bait files](docs/agent.md) on Windows, Linux and macOS | The file, and usually the account and the program |
| **scans the network** | [Addresses that no device has](docs/decoy-hosts.md), and servers that are not real | Where the scan comes from |
| **signs in to the next server** | [30 kinds of fake server](docs/protocol-decoys.md): SMB, Remote Desktop, SSH, SQL Server, Docker, printers, medical systems and more | The account, the machine and the tool they used |
| **listens for names to steal sign-ins** | [Questions for names that do not exist](docs/name-poisoning.md) | Which address runs Responder or a tool like it |
| **tries a cloud key or an account** | [Honey keys and accounts](docs/cloud-tripwires.md) in AWS, Azure, Google Cloud, Entra and [Active Directory](docs/identity-tripwires.md) | The first use, from the provider's own log |
| **takes a document home** | [Links, Word, Excel and PDF files, QR codes](docs/canaries.md) that report back to [a public address](docs/reachability.md) | When it was opened, and from where |
| **probes your web application** | [Decoy pages, a cookie and a form field](docs/web-deception.md) that people never see | Who is looking for a way in |
| **turns an AI assistant against you** | [Bait only an agent would use](docs/ai-agent-tripwires.md) | Which tool it called, and with what |
| **attacks with an AI agent** (ARTEX and the like) | [Decoys that lead it on](docs/ai-attackers.md): a note in one opens the next | That an AI agent is likely behind it, and every sign that says so |

One agent can [look like a whole rack of servers](docs/fingerprinting.md#several-servers-on-one-agent), each with its own system, names and versions. [Everything it does](docs/features.md) has the full list.

## Why this alert is worth getting up for

Most detection has to pick an attacker out of thousands of people doing similar things. A decoy does not. Nobody signs in as a service account that no service uses, or opens a payroll export that is on no list.

- **Few alerts.** There is no baseline to learn and no threshold to tune.
- **Early ones.** They come at the first search for passwords or the first try at another server.
- **Alerts that explain themselves:** what happened, how bad it is and what to do, in plain words your night shift can act on.

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Who signed in, from where, with which tool</strong><br><br>
      <a href="docs/screenshots/07-lateral-movement.png"><img src="docs/screenshots/07-lateral-movement.png" alt="The evidence of a sign-in on a decoy file server: the user j.morgan, the domain NORTHWIND, the workstation NWD-LT-0142 and the tool impacket"></a>
    </td>
    <td width="50%" valign="top">
      <strong>One address, every client it touched</strong><br><br>
      <a href="docs/screenshots/08-source.png"><img src="docs/screenshots/08-source.png" alt="A source page for one address: location, network, blocklists and its activity at two clients"></a>
    </td>
  </tr>
</table>

[See the rest of the console](docs/tour.md).

## What if someone breaks into Deceptionfield?

Ask that of anything you install on every machine. A decoy is built to be attacked, and the server behind it gives orders to every agent. So we assume that each part can fall, and limit what falls with it:

| If they take over | They still cannot |
|---|---|
| **A network decoy** | Get administrator rights, a file or the agent's credential. It runs in [a process without rights](docs/agent.md#the-decoys-own-process), and on Linux that process **cannot open a connection into your network** |
| **An agent's credential** | Use it somewhere else unnoticed: [two places at once](docs/agent.md#one-credential-one-machine) raise an alarm from the first request |
| **The manager** | Run a program on your machines. Agents take only a later release, [signed with a key kept offline](docs/agent.md#what-a-manager-can-make-it-do). Nor lift [the limits a machine's owner sets](docs/agent.md#what-this-machine-allows), or hide a hit that [the machine logs itself](docs/agent.md#the-machines-own-log-of-hits) |
| **One admin account** | Silence an alarm unnoticed: [your team is told who did it](docs/approvals.md#what-makes-it-quieter). Nor show captured passwords or change where updates come from, once you require [a second admin](docs/approvals.md) |
| **A backup** | Read it, once you [encrypt it](docs/backups.md#encrypt-them) to a key that is not on the server |

The machine's limits, its own log, the second admin and the encrypted backup are yours to switch on. New versions go to a few machines first and stop if one of them puts it back. What an attacker could still do is written down too, with a plan for that day: [If the manager is taken over](docs/compromise.md) and the [threat model](docs/threat-model.md).

## When the attacker is an AI agent

Programs such as ARTEX let an AI model plan and run a whole attack. The FBI warned in November 2026 of break-ins in under three hours, mostly with stolen or exposed passwords. Such an attacker has the weakness a person has: **it uses what it reads.** That is what decoys are made for.

- **The decoys hold up to being checked.** These programs ask the same thing twice and look whether what they did is still there. Ours pass, and `nmap -sV` now names each decoy as the server it claims to be.
- **One decoy leads to the next.** A note, a script, a row of settings names another decoy with a password that exists nowhere else. Whoever uses it has read and understood it — a person or an AI agent, never a scanner.
- **Each incident says who is behind it.** Whether an AI agent attacks, and why: that they used what they read, how fast, under which name. It is a help, not an alarm: every touch is reported as it always was.
- **You can keep one busy**: switch on an intranet without an end behind your web decoys, for a program that reads everything.

[How it works](docs/ai-attackers.md). [Everything that is new](CHANGELOG.md#028). Already running it? [Upgrade](docs/backups.md#upgrade); trails are **off for the clients you have** until you switch them on.

## Who it is for

| | You get |
|---|---|
| **A security team** | Lateral movement caught at its first step, sent to Slack, Teams, email, PagerDuty, [Wazuh](docs/wazuh.md), Splunk, Sentinel, Elasticsearch or syslog |
| **An MSSP** | All of it for every client from one console: isolation between clients, a password stolen at one [recognised at another](docs/breadcrumbs.md#used-at-another-client), a read-only client portal, tickets in ConnectWise, Autotask or HaloPSA, monthly reports with your brand and usage metering |
| **A researcher or a homelab** | A honeypot that keeps whole sessions: commands, [replays](docs/session-replay.md) and the malware they download, fetched through Tor and never run |

## Install it for real

The same command without the demo. If you tried the demo, [remove it](#will-it-get-in-the-way) first.

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.8-hf/install.sh | sh
```

1. **Open the address it prints** and enter the setup code. The wizard makes your account and connects a Slack or Teams channel.
2. **Add a client** (or your own organization) and copy one command to a machine. The same screen shows its agent connect.
3. **Touch a decoy yourself** and watch the incident arrive.

It needs 2 CPUs, 4 GB of memory and 20 GB of disk for a small site, or 4 CPUs and 8 to 16 GB for an MSSP with tens of clients ([measured](docs/scale.md)).

Rather read a script before you run it? [Download, verify, then run](docs/install.md#read-the-installer-first). [Install](docs/install.md) has every option: a public address with HTTPS, a Cloudflare tunnel, an SSH honeypot, and a mode that keeps no passwords.

## Questions people ask first

### Will it get in the way?

Decoys are added beside what you have. The one exception is bait you choose to put in people's SSH settings or shell history: each edit is recorded and taken out exactly. No playbook touches your systems. To remove the demo or the whole install, data included:

```sh
cd ~/deceptionfield && docker compose down -v && cd ~ && sudo rm -rf ~/deceptionfield
```

[Remove](docs/install.md#remove) has the details, and [the agent's page](docs/agent.md#the-linux-service) how to take it off a machine.

### It is quiet. Is it working?

Press **Check reach**: your agents try each other's decoys and tell you which machine can touch which, and what stands in between. It raises no alert.

<a href="docs/screenshots/17-check-reach.png"><img src="docs/screenshots/17-check-reach.png" alt="Check reach: ws-1 reaches 31 of 31 decoys, media-1 only 3 of 31, because a firewall drops the rest"></a>

<details>
<summary><strong>Will it cry wolf?</strong></summary>

Rarely, but not never. A curious colleague can open a bait file, and your own vulnerability scanner will find the decoys. Mark a source as expected for a day, a week or for good. If it ever uses a planted password, you still hear about it.

</details>

<details>
<summary><strong>Can an intruder tell that it is a decoy?</strong></summary>

A patient expert who studies one may. We make it hard: every decoy has its own names, versions, keys and contents, and CI looks for known honeypot giveaways on each change. By the time they are sure, they have touched it, and you know. [How it is done](docs/fingerprinting.md).

</details>

<details>
<summary><strong>How is it different from OpenCanary or T-Pot?</strong></summary>

They do other jobs well. [OpenCanary](https://opencanary.readthedocs.io/) is a honeypot you run on a host and that sends alerts: if one or two are all you need, it is the simpler choice. [T-Pot](https://github.security.telekom.com/2024/04/honeypot-tpot-24.04-released.html) gathers many honeypots to study attacks from the internet. Deceptionfield is for running deception inside networks you defend: bait that leads to decoys, an agent for your machines, incidents your team can work, and many clients in one place.

</details>

<details>
<summary><strong>Does my data leave?</strong></summary>

Only where you send it. Once a day a worker asks GitHub whether a newer version is out; it says nothing about you, and you can [turn it off](docs/backups.md#updates). AI features are off by default.

</details>

<details>
<summary><strong>Is it really free?</strong></summary>

Yes. Every feature is in the open edition under the [AGPL-3.0](LICENSE), with no price per seat and no paid tier, and you may use it to serve paying clients. [What the licence means for an MSSP](docs/agpl-for-mssps.md).

</details>

## How it fits together

```mermaid
flowchart LR
  A["Agents and sensors<br>fake servers, bait files,<br>planted passwords"] -- hits --> P["Public service<br>takes hits,<br>has no console"]
  T["Links, documents,<br>web traps"] -- hits --> P
  P --> D[("PostgreSQL")]
  M["Manager<br>console, API, rules"] --- D
  W["Workers<br>notices, reports,<br>cloud logs"] --- D
  W --> N["Slack, Teams, email,<br>SIEM, tickets"]
  M --> U["Your team<br>and your clients"]
```

This is an install with a public address. Without one, agents and links reach the manager directly inside your network. The manager and the database have no route to the internet: only the workers send outbound, to destinations you approve. [Architecture](docs/architecture.md) has the full picture.

## Documentation

New here: [Install](docs/install.md), [Protocol decoys](docs/protocol-decoys.md), [Breadcrumbs](docs/breadcrumbs.md) and [Notifications](docs/notifications.md) are enough for a first week. The [wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki) has day-to-day guides and runbooks.

<details>
<summary><strong>All documentation</strong></summary>

**Run it**

- [Everything it does](docs/features.md) · [Tour in pictures](docs/tour.md) · [Roadmap](docs/roadmap.md)
- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Changelog](CHANGELOG.md)
- [Signing in and second factors](docs/sign-in.md) · [A second admin approves](docs/approvals.md) · [Reachable tokens](docs/reachability.md) · [Backups, health and diagnostics](docs/backups.md)
- [High availability](docs/high-availability.md) · [Scale](docs/scale.md) · [Threat model](docs/threat-model.md) · [If the manager is taken over](docs/compromise.md) · [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) · [Support](SUPPORT.md)

**Deploy decoys**

- [Agent](docs/agent.md) · [Deploy with an RMM](docs/rmm.md) · [Protocol decoys](docs/protocol-decoys.md) · [Breadcrumbs](docs/breadcrumbs.md)
- [Decoy hosts](docs/decoy-hosts.md) · [Name poisoning detection](docs/name-poisoning.md) · [Web app deception](docs/web-deception.md)
- [Canary tokens](docs/canaries.md) · [Cloud tripwires](docs/cloud-tripwires.md) · [Identity tripwires](docs/identity-tripwires.md) · [AI-agent tripwires](docs/ai-agent-tripwires.md)
- [Research capture](docs/research.md) · [Payload fetching](docs/payload-fetching.md) · [Packet capture](docs/packet-capture.md) · [Session replay](docs/session-replay.md)
- [Fingerprint resistance](docs/fingerprinting.md) · [Decoy replies by a self-hosted model](docs/llm-replies.md)

**Operate it**

- [Console](docs/console.md) · [Monitoring](docs/monitoring.md) · [Notifications and integrations](docs/notifications.md) · [Wazuh](docs/wazuh.md)
- [Source enrichment](docs/enrichment.md) · [Sources](docs/sources.md) · [Insights](docs/insights.md) · [Campaigns](docs/campaigns.md)
- [Feeds: blocklists, MISP, Suricata, Prometheus](docs/feeds.md) · [Custom detections](docs/detections.md) · [Playbook packs](docs/playbook-packs.md)
- [Monthly client reports](docs/reports.md) · [Usage metering](docs/usage-metering.md)

**Extend it**

- [REST API](docs/api.md) · [MCP server](docs/mcp.md) · [AI summaries](docs/ai.md)

</details>

## Take part

- **Run a managed security service?** We are looking for design partners who will try it with real clients. [Open an issue](https://github.com/ahmadjehad2000/deceptionfield/issues/new) and say hello.
- **Found something?** [Report a bug or ask for a decoy](https://github.com/ahmadjehad2000/deceptionfield/issues/new). For a vulnerability, use the [security policy](SECURITY.md).
- **Want to help?** [CONTRIBUTING.md](CONTRIBUTING.md) has the setup and the tests.
- **Find it useful?** A star helps other defenders find it.

[What is new](CHANGELOG.md#026-hf) · [Threat model](docs/threat-model.md) · [Support](SUPPORT.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [AGPL-3.0](LICENSE)
