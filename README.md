<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-ember.svg">
    <img src="assets/lockup-ember-ink.svg" alt="Deceptionfield" width="460">
  </picture>
</p>

<p align="center">
  <strong>The open-source deception platform for MSSPs, security teams and researchers.</strong><br>
  Fake SMB, RDP and LDAP servers on your network in one command. The first sign-in is an incident that names the account, the domain and the workstation that tried it.
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/deceptionfield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ahmadjehad2000/deceptionfield/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/ahmadjehad2000/deceptionfield/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/deceptionfield?sort=semver"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Multi-tenant" src="https://img.shields.io/badge/multi--tenant-MSSP%20ready-success">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-Docker%20Compose-2496ED">
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB">
  <img alt="Go agent" src="https://img.shields.io/badge/agent-Go-00ADD8">
</p>

---

## Why deception

Most detection has to tell an attacker apart from thousands of legitimate users doing similar things. A decoy does not have that problem. Nobody has a reason to open the fake payroll export, sign in as the service account that no service uses, call the cloud key that opens nothing, or connect to the server that does not exist. One touch is a signal, and it arrives early: while the intruder is still looking around.

Deceptionfield gives you that signal without a vendor, a cloud account or a per-seat price. You run it yourself and your data stays with you. It is built from the ground up for a provider that looks after many clients, and works just as well for a single organization.

- **High-signal by design.** Every alert comes from something that has no legitimate use. No baselines, no tuning, no alert fatigue.
- **One platform, every surface.** Network, endpoint, cloud, identity and AI agents, in one console with one incident model.
- **Built for service providers.** Tenancy, roles, routing, ticketing, client reports and usage metering are part of the core, not an add-on.
- **Yours to run and extend.** Open source under AGPL-3.0, a documented REST API, an MCP server and standard formats (OCSF, MITRE ATT&CK).

## Pick your path

| You are | Start with | What you get |
|---|---|---|
| **A homelab or a researcher** | `DF_PROFILE=research` at install | An SSH honeypot (Cowrie) and protocol decoys that keep whole sessions: commands, passwords (encrypted) and the payloads intruders download, fetched through Tor and kept unrun. Export it all as JSON lines or STIX. See [Research capture](docs/research.md). |
| **A security team** | The agent on a few servers, [protocol decoys](docs/protocol-decoys.md), [breadcrumbs](docs/breadcrumbs.md) on endpoints | Lateral movement caught at its first step: a planted credential used, a fake file server signed in to, a [poisoner](docs/name-poisoning.md) answering on the LAN, a [decoy host](docs/decoy-hosts.md) swept. One organization, no tenancy to set up. |
| **An MSSP** | The setup wizard in `mssp` mode | Everything above for every client, with tenancy, roles, a client portal, PSA tickets, monthly reports and usage metering. |

Not ready to deploy? `DF_DEMO=1` at install fills the console with two demo clients whose hits raise every rule.

## What it does

| | |
|---|---|
| **Decoys on the network** | A sensor or the agent serves decoy documents over HTTP and HTTPS, and [protocol decoys](docs/protocol-decoys.md) that speak SMB, Remote Desktop, LDAP, SQL Server, MySQL, Redis, Telnet, FTP, SNMP, VNC, Git and the Kubernetes API just far enough to read who signs in. A Windows domain account tried on a fake file server is `decoy-lateral-movement`, with its domain, workstation and the tool that sent it (impacket, NetExec, smbclient). A challenge-response is tested against your planted passwords and never stored. An isolated SSH decoy (Cowrie) keeps whole sessions. |
| **Decoy hosts and poisoner detection** | A Linux agent claims [addresses no device has](docs/decoy-hosts.md) and answers on them: an ARP sweep or a port scan that reaches one is an incident. Every agent asks the LAN for [names that do not exist](docs/name-poisoning.md): an answer means Responder or another LLMNR, NetBIOS or mDNS poisoner. |
| **Breadcrumbs** | [Credential files](docs/breadcrumbs.md) planted on endpoints (FileZilla, MySQL, SMB, Git, Redis), each copy with its own password, that point at a protocol decoy. Using one is critical, and the incident names the host it was read on. |
| **Decoys on endpoints** | One Go agent for Windows, Linux and macOS places decoy files and reports the moment one is tampered with: changed, renamed or deleted on every platform, and opened on Windows and Linux, with the user and process behind it. Deploy it with a one-time token or through your RMM. |
| **Canary tokens** | Links, DNS names and [files](docs/canaries.md#file-tokens) you plant where no agent can go: Word, Excel and PDF documents that call home when opened, a QR code, a Windows folder, a WireGuard profile, a MySQL dump, a kubeconfig with its own decoy Kubernetes API, and an email address. |
| **Web app traps** | A [middleware](docs/web-deception.md) for Python and Node puts decoy routes, a honey cookie and a hidden form field inside your own web application. A changed honey cookie is someone editing requests by hand. |
| **Research capture and payloads** | On by default: commands, sessions and passwords (encrypted, 30 days, revealed only through an audited action). URLs an intruder tries to download are [fetched through Tor](docs/payload-fetching.md), hashed, typed and checked against URLhaus, never run. Switch any deployment to `standard`. |
| **Cloud and identity tripwires** | Honey AWS keys, Azure applications, GCP service accounts, Entra users and Active Directory accounts. Use is read from the provider's own logs, or sent by a signed forwarder on a domain controller. Kerberoasting a honey account raises its own rule. |
| **AI-agent tripwires** | A decoy MCP tool server, a honey LLM API key with its own endpoint, canary documents that tell an automated reader to call home, and a decoy agent card. They catch an intruder driving an agent, and an agent that follows instructions it found in what it read. |
| **Who is behind an address** | Every source address is [profiled from open data](docs/enrichment.md) the manager downloads: country, city and network (DB-IP Lite, IPtoASN), hosting or Tor exit, and the open blocklists that list it (abuse.ch Feodo Tracker, CINS Army, blocklist.de, Emerging Threats, the Tor exit list). No address is sent to any lookup service; reverse DNS goes through Tor. An internal address is matched to the agent host that owns it. |
| **One attacker, across every client** | The [source view](docs/sources.md) shows everything one address touched across all clients: incidents, decoys, techniques, user names tried, tools and related sources that share a password, a tool or a network. A client's own people see only their own. |
| **Insights** | Headline figures against the period before, findings over time, an ATT&CK heat map, the kill chain, top sources and decoys, a world map, hour-of-week activity and cross-client campaigns, on the dashboard and in each client's portal. See [Insights](docs/insights.md). |
| **Custom detections as YAML** | [Write detections](docs/detections.md) in a Sigma-like YAML in the console or keep them in Git: match on protocol, credential, tool, session, source country, network or blocklist, with thresholds. Backtest on 30 days before saving; `deceptionfield detections validate` in CI. |
| **Playbook packs** | [Fourteen packs](docs/playbook-packs.md) (ransomware, AD lateral movement, credential theft, cloud keys, Kubernetes, AI agents and more), each a checklist on the incident and safe automation: raise severity, notify, open a PSA ticket, tag, quiet repeats. Turned on per organization or client, dry run first. Nothing touches a client's systems. |
| **Agent health** | Every agent reports its listeners, decoy files, queue, memory, disk, clock and capture backend. Problems show on its page and in monitoring. See [Agent](docs/agent.md#health-and-status). |
| **Opt-in packet capture** | Off by default. Turned on per agent, it keeps the packets of the attacker's conversation with a decoy, and nothing else, on Linux, macOS and Windows: encrypted on the manager, a pcapng download and a reassembled transcript for an MSSP admin, both audited. Setup scripts for each OS. See [Packet capture](docs/packet-capture.md). |
| **Incidents, not event streams** | Rules with severities and MITRE ATT&CK techniques group findings into incidents. Each incident explains itself from a fixed playbook: what happened, how bad, what to do next. |
| **Notifications and tickets** | Webhook, Slack, Microsoft Teams, email, PagerDuty, Opsgenie, syslog, Splunk HEC, [Microsoft Sentinel](docs/notifications.md#microsoft-sentinel) and Elasticsearch. One ticket per incident in ConnectWise, Autotask or HaloPSA, updated as the incident moves. Every notice carries an OCSF Detection Finding. |
| **Session replay and campaigns** | A research shell's session [plays back](docs/session-replay.md) in the evidence, as the intruder saw it, and downloads as an asciinema recording. [Campaigns](docs/campaigns.md) group sources across every client that used the same tool or tried the same password. |
| **Sharing by pull only** | [Firewall blocklists](docs/feeds.md) for Palo Alto, FortiGate and pfSense, a MISP feed, Suricata rules and Prometheus metrics with a Grafana dashboard, each read with a token that can read nothing else. Nothing is pushed anywhere. |
| **Multi-client by design** | Organization, clients and sites, with roles at each level, per-client routing, quotas, an audit log and tenant isolation that is tested route by route. |
| **MSSP dashboard and client portal** | Clients ranked by what needs attention; health of sensors, decoys, coverage and deliveries derived on request; a read-only portal for the client's own people. |
| **Reports and metering** | A white-label monthly PDF per client, and a usage export (events, peak sensors, decoys and tokens per month) as JSON or CSV. |
| **API and MCP** | A versioned REST API with tokens, and an MCP server that gives an AI client the same data under the same roles. |
| **Optional AI summaries** | Off by default. Point it at Ollama or any OpenAI-compatible server and switch it on per client. Client data is replaced by placeholders before it goes to a provider you do not run. Everything works with AI off. |

## See it

**One sign-in on a fake file server, and you know who and from where.** impacket on workstation NWD-LT-0142 tried the domain account `j.morgan` on a decoy SMB server. The NTLM response was tested against the planted passwords and not kept. From `deceptionfield demo`.

<a href="docs/screenshots/07-lateral-movement.png"><img src="docs/screenshots/07-lateral-movement.png" alt="The evidence of a critical lateral-movement finding: the user name, domain and workstation of an NTLM sign-in on a decoy SMB server, the client tool impacket, and the ATT&CK techniques" width="720"></a>

**What the decoys saw, at a glance.** The dashboard opens with the period's figures against the one before, findings over time and the ATT&CK techniques reached; below them, sources, decoys, the kill chain, a world map, cross-client campaigns and every client ranked by what needs attention.

![The insights dashboard: headline figures, findings over time by severity and the ATT&CK techniques reached](docs/screenshots/01-dashboard.png)

**One address, every client it touched.** Where it is, whose network, which blocklists list it, what it did at each client and which other sources share its passwords, tools or network.

<a href="docs/screenshots/08-source.png"><img src="docs/screenshots/08-source.png" alt="A source page: location, network and blocklists of 198.51.100.77, its activity at two clients, the user names it tried and a related source" width="720"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Incidents that explain themselves</strong><br>
      What happened, how bad it is and what to do, with ATT&amp;CK techniques and the timeline of findings.<br><br>
      <a href="docs/screenshots/02-incident.png"><img src="docs/screenshots/02-incident.png" alt="An incident page with its playbook explanation and timeline"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Health and coverage per client</strong><br>
      Which surfaces are protected, which sensors and decoys need a look, and whether alerts are being delivered.<br><br>
      <a href="docs/screenshots/03-client-monitoring.png"><img src="docs/screenshots/03-client-monitoring.png" alt="A client's monitoring page: coverage, sensors, decoys and delivery health"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Tripwires for cloud, identity and AI agents</strong><br>
      A decoy MCP server, a honey LLM key, a honey AWS key and a honey Entra user, each with its hits and what to plant.<br><br>
      <a href="docs/screenshots/04-tripwires.png"><img src="docs/screenshots/04-tripwires.png" alt="Canary tokens of several kinds with their hits"></a>
    </td>
    <td width="50%" valign="top">
      <strong>One incident queue across all clients</strong><br>
      Severity, state, client, site and source in one list, from open to resolved.<br><br>
      <a href="docs/screenshots/05-incidents-list.png"><img src="docs/screenshots/05-incidents-list.png" alt="The incident list across clients"></a>
    </td>
  </tr>
</table>

**Evidence of what the intruder did.** A sign-in tried on a decoy shows the request, the user name tried and what was sent. The password is kept as a keyed fingerprint and a shape; research capture (the default, see [Research capture](docs/research.md)) also keeps its cleartext, encrypted, for 30 days, shown to an MSSP admin only through an audited reveal.

<a href="docs/screenshots/06-evidence.png"><img src="docs/screenshots/06-evidence.png" alt="An incident with a finding's evidence open: the request, the user name tried and the redacted body" width="720"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Detections you write</strong><br>
      YAML in the console, checked with the line of any mistake, and a backtest over the last 30 days before you save.<br><br>
      <a href="docs/screenshots/09-detection.png"><img src="docs/screenshots/09-detection.png" alt="The detection editor with a YAML rule and its backtest results"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Playbooks, on when you want them</strong><br>
      Fourteen packs by use case, each on for every client, one client, or in dry run.<br><br>
      <a href="docs/screenshots/11-playbooks.png"><img src="docs/screenshots/11-playbooks.png" alt="Playbook packs grouped by use case, with their steps, actions and where each is on"></a>
    </td>
  </tr>
</table>

**The packets, when you turn them on.** With packet capture on for an agent, the attacker's conversation with the decoy is kept encrypted: a pcapng for Wireshark and a transcript in the console, for an MSSP admin only.

<a href="docs/screenshots/10-packet-capture.png"><img src="docs/screenshots/10-packet-capture.png" alt="A finding's packet capture: an SMB negotiate from the attacker and the decoy's answer as a hex and text transcript" width="720"></a>

## How it fits together

```mermaid
flowchart LR
  subgraph Client environments
    A[Go agent<br>decoy files, protocol decoys,<br>decoy hosts, poison watch]
    S[Docker sensor<br>HTTP / protocol / SSH decoys]
    T[Canary tokens<br>links, DNS, files, honey credentials,<br>AI-agent lures]
    WT[Web app middleware<br>decoy routes, honey cookie]
  end
  subgraph Your host
    I[Ingress] --> M[Manager<br>API, console, rules]
    M --- DB[(PostgreSQL)]
    W[Worker<br>deliveries, reports, metering] --- DB
    C[Cloud worker<br>CloudTrail, Entra, GCP logs] --- DB
    AI[AI worker<br>optional summaries] --- DB
  end
  A -- events --> I
  S -- events --> I
  T -- hits --> I
  WT -- signed reports --> I
  W --> N[Slack, Teams, email, PagerDuty,<br>Opsgenie, SIEM, PSA]
  M --> U[Console, client portal,<br>REST API, MCP]
```

The manager and the database have no route to the internet. Only the workers send outbound, to destinations the host configuration approves. See [Architecture](docs/architecture.md).

## Quick start

You need Linux with Docker (Compose v2) and curl.

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.4-rc.1/install.sh | sh
```

Add `DF_DEMO=1` before `sh` to start with two demo clients, `DF_PROFILE=research` for the SSH honeypot, or `DF_CAPTURE=standard` to keep no cleartext passwords or sessions anywhere (`curl ... | DF_DEMO=1 sh`).

The installer pulls the published image, starts PostgreSQL, the manager, a worker and a sensor in `~/deceptionfield`, bound to `127.0.0.1`, and prints a one-time setup code:

```
Open http://127.0.0.1:19720/app/setup and enter this setup code: <code>
```

Open that address, create the first administrator, and the setup wizard takes you through your organization, a first client and its first decoys. To see a detection end to end, open `http://127.0.0.1:19721/build-inventory`: the sample decoy is there, and the request appears in the console.

The image is signed by this repository's release workflow, and the installer checks that signature when [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is installed. To run exactly the source you can read instead, build the image from a checkout:

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield.git
cd deceptionfield
docker build -t deceptionfield:dev .
DF_IMAGE=deceptionfield DF_VERSION=dev ./install.sh
```

[Install](docs/install.md) covers both paths, the options, the optional services and how to verify a release.

### Upgrading

Back up first ([Configuration](docs/configuration.md#backup)), set `DF_VERSION` to the new release in `~/deceptionfield/.env`, then pull, migrate and restart:

```sh
cd ~/deceptionfield
docker compose pull
docker compose run --rm manager --config /config/manager.toml migrate
docker compose up -d
```

The [changelog](CHANGELOG.md) lists what each release changes and anything to do beyond these steps. From 0.2.3 to 0.2.4 the migration step adds the database migrations the changelog lists, every account sets a second factor, and research capture becomes the default for every deployment: read [Upgrading from 0.2.3](CHANGELOG.md#upgrading-from-023) first. Enrolled agents keep running, and get the new decoys once they are replaced.

## Free and open source

Deceptionfield is free software under the [AGPL-3.0](LICENSE). Every feature is in the open edition: there is no paid tier and nothing is held back.

## Roadmap

Deceptionfield delivers the full platform above today. Next on the list:

- The newest MCP protocol revision, alongside the revision supported today.
- AI-assisted decoy planning that tailors each client's plan to its environment.
- The new decoy surfaces in the coverage score.

Follow progress in [the roadmap](docs/roadmap.md).

**Design partners wanted.** If you run a managed security service and want to deploy Deceptionfield on real client environments, with your feedback shaping the next releases, [open an issue](https://github.com/ahmadjehad2000/deceptionfield/issues/new).

## Documentation

**Run it**

- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Verification](docs/verification.md) · [Changelog](CHANGELOG.md)
- [Reachable tokens](docs/reachability.md) · [Backups, health and diagnostics](docs/backups.md) · [High availability](docs/high-availability.md) · [Scale](docs/scale.md)
- [Threat model](docs/threat-model.md) · [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) · [Support](SUPPORT.md)

**Deploy decoys**

- [Agent](docs/agent.md) · [Deploy with an RMM](docs/rmm.md) · [Protocol decoys](docs/protocol-decoys.md) · [Breadcrumbs](docs/breadcrumbs.md)
- [Decoy hosts](docs/decoy-hosts.md) · [Name poisoning detection](docs/name-poisoning.md) · [Web app deception](docs/web-deception.md)
- [Canary tokens](docs/canaries.md) · [Cloud tripwires](docs/cloud-tripwires.md) · [Identity tripwires](docs/identity-tripwires.md) · [AI-agent tripwires](docs/ai-agent-tripwires.md)
- [Research capture](docs/research.md) · [Payload fetching](docs/payload-fetching.md) · [Packet capture](docs/packet-capture.md) · [Session replay](docs/session-replay.md)
- [Fingerprint resistance](docs/fingerprinting.md) · [Decoy replies by a self-hosted model](docs/llm-replies.md)

**Operate it**

- [Console](docs/console.md) · [Signing in and second factors](docs/sign-in.md) · [Monitoring](docs/monitoring.md) · [Notifications and integrations](docs/notifications.md)
- [Source enrichment](docs/enrichment.md) · [Sources](docs/sources.md) · [Insights](docs/insights.md) · [Campaigns](docs/campaigns.md)
- [Feeds: blocklists, MISP, Suricata, Prometheus](docs/feeds.md)
- [Custom detections](docs/detections.md) · [Playbook packs](docs/playbook-packs.md)
- [Monthly client reports](docs/reports.md) · [Usage metering](docs/usage-metering.md)

**Extend it**

- [REST API](docs/api.md) · [MCP server](docs/mcp.md) · [AI summaries](docs/ai.md)

The [wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki) has the administrator and system guides: day-to-day tasks, runbooks and reference.

## Security

Deceptionfield is built to sit safely inside the networks it protects: tenants are isolated from each other, secrets live in files on your host or, when typed in the console, encrypted in the database, and never appear in logs or API answers; only the workers can reach approved outside destinations. CI scans the code and dependencies and fuzzes every decoy parser; there has been no third-party audit. The [threat model](docs/threat-model.md) says what is and is not protected. To report a vulnerability privately, see the [security policy](SECURITY.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the tests and how to run a stack from a checkout. Please read the [code of conduct](CODE_OF_CONDUCT.md).

## License

[AGPL-3.0](LICENSE). You can use, modify and run it, including to provide a service to your clients. If you offer a modified version over a network, you must make its source available to its users. [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) answers the usual questions (it is not legal advice).
