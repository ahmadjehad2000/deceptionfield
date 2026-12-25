<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-ember.svg">
    <img src="assets/lockup-ember-ink.svg" alt="Deceptionfield" width="420">
  </picture>
</p>

<h1 align="center">Catch the intruder while they are still looking around</h1>

<p align="center">
  Plant fake servers, files and passwords that nobody has a reason to touch.<br>
  When someone does, you get one clear incident: what they touched, where from, and what to do next.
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

**Try it with demo data.** You need Linux with Docker and curl:

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh \
  | DF_DEMO=1 sh
```

It takes about a minute on a fast connection and listens on your own machine only. Open the address it prints, enter the code, and look around two demo clients. [One command removes it](#will-it-get-in-the-way).

<p align="center">
  <a href="#how-an-intruder-gives-themselves-away">See it work</a> ·
  <a href="docs/tour.md">Tour in pictures</a> ·
  <a href="#what-if-someone-breaks-into-deceptionfield">Its own security</a> ·
  <a href="#install-it-for-real">Install</a> ·
  <a href="#questions-people-ask-first">Questions</a> ·
  <a href="#documentation">Docs</a>
</p>

<a href="docs/screenshots/01-dashboard.png"><img src="docs/screenshots/01-dashboard.png" alt="The dashboard: headline figures against the week before, findings over time by severity and the ATT&amp;CK techniques reached"></a>

## How an intruder gives themselves away

<img src="docs/screenshots/00-story.gif" alt="Three steps. One: on workstation fin-ws-07 someone reads a file with a user name and password that you planted. Two: from another address they use it with smbclient on a file server that is a decoy. Three: the console shows a critical incident, Planted credential used on a decoy, stolen from fin-ws-07, with what happened, how bad it is and what to do.">

1. **You plant a password.** Every machine gets its own copy, and it opens nothing real.
2. **The intruder finds it and tries it** on a file server that is a decoy as well.
3. **You learn two things at once:** someone is inside, and `fin-ws-07` is the machine to look at first, because only its copy had that password.

We played the intruder. Everything else is real: the agent, Samba's own `smbclient`, the output and the incident, which the console had within four seconds of the sign-in.

## Why this works when other alerts do not

Most detection has to pick an attacker out of thousands of people doing similar things. A decoy does not. Nobody signs in as a service account that no service uses, or opens the payroll export that is not on any list.

- **Few alerts, each worth a look.** There is no baseline to learn and no threshold to tune.
- **It comes early**, at the first search for passwords or the first try at another server.
- **It explains itself.** Every incident says what happened, how bad it is and what to do, in plain words your night shift can act on.
- **It stays yours.** No vendor cloud, no price per seat, no paid tier.

## What you can plant

| Plant | And catch |
|---|---|
| **[Fake servers](docs/protocol-decoys.md)**: 30 kinds, from SMB, Remote Desktop, SSH and SQL Server to Docker, printers, medical systems and AI model servers | Someone moving through the network, with the account, machine and tool they used |
| **[Passwords](docs/breadcrumbs.md) and [files](docs/agent.md)** on Windows, Linux and macOS machines | Which machine was searched, and usually by which account and program |
| **[Cloud keys and accounts](docs/cloud-tripwires.md)** for AWS, Azure, Google Cloud, Entra and [Active Directory](docs/identity-tripwires.md), and [a bait secret or bucket](docs/cloud-tripwires.md#a-bait-secret-and-a-bait-bucket) in Google Cloud | A leaked key or a harvested account the first time it is used, and an account that reads what it should not |
| **[Links, documents, QR codes and email addresses](docs/canaries.md)** | A file or a page in the wrong hands, inside your network or, with [a public address](docs/reachability.md), anywhere |
| **[Traps in your web application](docs/web-deception.md)** | Scanners and people looking for a way in |
| **[Bait for AI agents](docs/ai-agent-tripwires.md)** | An assistant that was told to steal, or follows planted instructions |

One agent can [look like a whole rack of servers](docs/fingerprinting.md#several-servers-on-one-agent), each with its own system, names and versions. It also spots [Responder and other name poisoners](docs/name-poisoning.md). [Everything it does](docs/features.md) has the full list.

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
| **A network decoy** | Get administrator rights, or the agent's own credential. The decoys run in [a process without rights](docs/agent.md#the-decoys-own-process) |
| **The manager** | Run a program on your machines. Agents take only a later release, [signed with a key kept offline](docs/agent.md#what-a-manager-can-make-it-do), and refuse files that can run |
| **One admin account** | Show captured passwords or change where updates come from, once you require [a second admin](docs/approvals.md) |
| **A backup** | Read it, once you [encrypt it](docs/backups.md#encrypt-them) to a key that is not on the server |

New versions go to a few machines first and stop if one of them puts it back. You switch on the last two rows yourself, and a Linux agent installed before 0.2.5-hotfix needs [one command](docs/agent.md#the-decoys-own-process) for the first row. What an attacker could still do is written down too, with a plan for that day: [If the manager is taken over](docs/compromise.md) and the [threat model](docs/threat-model.md).

## Who it is for

| | You get |
|---|---|
| **A security team** | Lateral movement caught at its first step, sent to Slack, Teams, email, PagerDuty, [Wazuh](docs/wazuh.md), Splunk, Sentinel, Elasticsearch or syslog |
| **An MSSP** | All of it for every client from one console: isolation between clients, a password stolen at one [recognised at another](docs/breadcrumbs.md#used-at-another-client), a read-only client portal, tickets in ConnectWise, Autotask or HaloPSA, monthly reports with your brand and usage metering |
| **A researcher or a homelab** | A honeypot that keeps whole sessions: commands, [replays](docs/session-replay.md) and the malware they download, fetched through Tor and never run |

## Install it for real

The same command without the demo. If you tried the demo, [remove it](#will-it-get-in-the-way) first.

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh | sh
```

1. **Open the address it prints** and enter the setup code. The wizard makes your account and connects a Slack or Teams channel.
2. **Add a client** (or your own organization) and copy one command to a machine. The same screen shows its agent connect.
3. **Touch a decoy yourself** and watch the incident arrive.

Rather read a script before you run it? [Download, verify, then run](docs/install.md#read-the-installer-first). [Install](docs/install.md) has every option: a public address with HTTPS, a Cloudflare tunnel, an SSH honeypot, and a mode that keeps no passwords.

**Already running it?** [Upgrade](docs/backups.md#upgrade). Version 0.2.5 cannot announce 0.2.5-hotfix by itself, so read [what it asks of you](CHANGELOG.md#upgrading-from-025) first.

## Questions people ask first

### Will it get in the way?

Decoys are added beside what you have. The one exception is bait you choose to put in people's SSH settings or shell history: each edit is recorded and taken out exactly. No playbook touches your systems. To remove the demo or the whole install, data included:

```sh
cd ~/deceptionfield && docker compose down -v && cd ~ && sudo rm -rf ~/deceptionfield
```

[Remove](docs/install.md#remove) has the details, and [the agent's page](docs/agent.md#the-linux-service) how to take it off a machine.

### What does it need?

2 CPUs, 4 GB of memory and 20 GB of disk for a small site; 4 CPUs and 8 to 16 GB for an MSSP with tens of clients ([measured](docs/scale.md)).

### Will it cry wolf?

Rarely, but not never. A curious colleague can open a bait file, and your own vulnerability scanner will find the decoys. Mark a source as expected for a day, a week or for good.

### It is quiet. Is it working?

Press **Check reach**: your agents try each other's decoys and tell you which machine can touch which, and what stands in between. It raises no alert.

<a href="docs/screenshots/17-check-reach.png"><img src="docs/screenshots/17-check-reach.png" alt="Check reach: ws-1 reaches 31 of 31 decoys, media-1 only 3 of 31, because a firewall drops the rest"></a>

### How is it different from OpenCanary or T-Pot?

They do other jobs well. [OpenCanary](https://opencanary.readthedocs.io/) is a honeypot you run on a host and that sends alerts: if one or two are all you need, it is the simpler choice. [T-Pot](https://github.security.telekom.com/2024/04/honeypot-tpot-24.04-released.html) gathers many honeypots to study attacks from the internet. Deceptionfield is for running deception inside networks you defend: bait that leads to decoys, an agent for your machines, incidents your team can work, and many clients in one place.

### Does my data leave?

Only where you send it. Once a day a worker asks GitHub whether a newer version is out; it says nothing about you, and you can [turn it off](docs/backups.md#updates). AI features are off by default.

### How mature is it?

Young, and tested hard. Real use has sent back 38 gaps, and all are closed. Every release is signed, and CI attacks the decoys' parsers with random input and looks for known honeypot giveaways. There has been no third-party audit, and [some checks still need real systems we do not have](docs/verification.md#on-your-own-systems-what-is-not-verified-yet), such as a Mac, Microsoft Sentinel in Azure and the bait secret on Google Cloud.

### Is it really free?

Yes. Every feature is in the open edition under the [AGPL-3.0](LICENSE), and you may use it to serve paying clients. [What the licence means for an MSSP](docs/agpl-for-mssps.md).

## How it fits together

```mermaid
flowchart LR
  subgraph Client environments
    A[Go agent<br>decoy files, protocol decoys,<br>decoy hosts, breadcrumbs]
    S[Docker sensor<br>protocol and SSH decoys]
    T[Canary tokens<br>links, DNS, files, honey credentials,<br>AI-agent lures]
    WT[Web app middleware]
  end
  subgraph Your host
    P[Caddy or a Cloudflare tunnel] --> E[Public service<br>takes events and hits,<br>has no console]
    E --- DB[(PostgreSQL)]
    M[Manager<br>API, console, rules] --- DB
    W[Workers<br>deliveries, reports, enrichment,<br>payloads, cloud logs, AI] --- DB
    B[Backup service] --- DB
  end
  A -- events --> P
  S -- events --> P
  T -- hits --> P
  WT -- signed reports --> P
  W --> N[Slack, Teams, email, PagerDuty,<br>Opsgenie, SIEM, Sentinel, PSA]
  M --> U[Console, client portal,<br>REST API, MCP]
  F[Firewalls, MISP, Suricata,<br>Prometheus] -- pull --> M
```

This is an install with a public address. Without one, agents and links reach the manager directly inside your network. The manager and the database have no route to the internet: only the workers send outbound, to destinations you approve. See [Architecture](docs/architecture.md).

## Documentation

New here: [Install](docs/install.md), [Protocol decoys](docs/protocol-decoys.md), [Breadcrumbs](docs/breadcrumbs.md) and [Notifications](docs/notifications.md) are enough for a first week. The [wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki) has day-to-day guides and runbooks.

<details>
<summary><strong>All documentation</strong></summary>

**Run it**

- [Everything it does](docs/features.md) · [Tour in pictures](docs/tour.md) · [Roadmap](docs/roadmap.md)
- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Verification](docs/verification.md) · [Changelog](CHANGELOG.md)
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

[What is new](CHANGELOG.md#025-hotfix) · [Threat model](docs/threat-model.md) · [Support](SUPPORT.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [AGPL-3.0](LICENSE)
