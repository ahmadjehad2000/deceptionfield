<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-ember.svg">
    <img src="assets/lockup-ember-ink.svg" alt="Deceptionfield" width="460">
  </picture>
</p>

<p align="center">
  <strong>The open-source deception platform for MSSPs, security teams and researchers.</strong><br>
  Fake file servers, databases, model servers and credentials across every client you look after. The first touch is an incident that names the account, the machine and the tool behind it.
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/deceptionfield/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ahmadjehad2000/deceptionfield/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/ahmadjehad2000/deceptionfield/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/ahmadjehad2000/deceptionfield?include_prereleases&sort=semver"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Multi-tenant" src="https://img.shields.io/badge/multi--tenant-MSSP%20ready-success">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-Docker%20Compose-2496ED">
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB">
  <img alt="Go agent" src="https://img.shields.io/badge/agent-Go-00ADD8">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#see-it">Screenshots</a> ·
  <a href="#what-it-does">Features</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="https://github.com/ahmadjehad2000/deceptionfield/wiki">Wiki</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

<a href="docs/screenshots/01-dashboard.png"><img src="docs/screenshots/01-dashboard.png" alt="The insights dashboard: headline figures against the week before, findings over time by severity and the ATT&amp;CK techniques reached" width="760"></a>

## Why deception

Most detection has to tell an attacker apart from thousands of people doing similar things. A decoy does not. Nobody has a reason to open the fake payroll export, sign in as the service account no service uses, call the cloud key that opens nothing, or connect to the server that does not exist. One touch is a signal, and it comes early: while the intruder is still looking around.

Deceptionfield gives you that signal without a vendor, a cloud account or a per-seat price. You run it yourself and your data stays with you. It is built for a provider that looks after many clients, and works the same for one organization.

- **High signal by design.** Every alert comes from something with no legitimate use. No baselines, no tuning.
- **Every surface, one console.** Network, endpoint, cloud, identity, web apps and AI agents, with one incident model.
- **Built for service providers.** Tenancy, roles, routing, tickets, client reports and usage metering are in the core.
- **Yours to run and extend.** AGPL-3.0, a REST API, an MCP server, and standard formats: OCSF, MITRE ATT&CK, STIX, asciinema, pcapng.

## New in 0.2.4

**0.2.4 is out.** An MSSP ran its release candidate at a customer and sent back 21 gaps; all are closed ([what changed](CHANGELOG.md#024)). Upgrading? Read the notes [from 0.2.4rc2](CHANGELOG.md#upgrading-from-024rc2) or [from 0.2.3](CHANGELOG.md#upgrading-from-023), and [what is not verified on real systems yet](#not-yet-verified-on-real-systems).

- **Catch lateral movement, not just a touch.** [30 protocol decoys](docs/protocol-decoys.md), including SSH, SMB, RDP, LDAP, SQL Server, PostgreSQL, Docker, Elasticsearch and fake Ollama and OpenAI-compatible servers; [breadcrumbs](docs/breadcrumbs.md) that lead to them; [decoy hosts](docs/decoy-hosts.md) on Linux, Windows and macOS, IPv4 and IPv6; and [poisoner detection](docs/name-poisoning.md).
- **Keep what the intruder did.** [Research capture](docs/research.md) on by default, [session replay](docs/session-replay.md), [payloads fetched through Tor](docs/payload-fetching.md) and opt-in [packet capture](docs/packet-capture.md).
- **Decoys that pass a second look.** A [persona](docs/fingerprinting.md) per deployment, or [one per address](docs/fingerprinting.md#several-servers-on-one-agent) so one agent looks like a rack of servers, our own fingerprint suite in CI, an optional tarpit, and [replies from a self-hosted model](docs/llm-replies.md).
- **Work it as a team.** Assignees, notes, expected sources, [sources across clients](docs/sources.md), [campaigns](docs/campaigns.md), [insights](docs/insights.md), [YAML detections](docs/detections.md) and fourteen [playbook packs](docs/playbook-packs.md).
- **Run it from the console.** Every setting in [Settings](docs/configuration.md), [a second factor](docs/sign-in.md) for every account, [scheduled backups, an install health page and a diagnostics bundle](docs/backups.md), agents that [update themselves](docs/agent.md) and run [with only the rights their decoys need](docs/agent.md#the-linux-service), and [reachable tokens](docs/reachability.md) through Caddy or a Cloudflare tunnel.
- **Share by pull only.** [Firewall blocklists, a MISP feed, Suricata rules and Prometheus metrics](docs/feeds.md), a [Microsoft Sentinel](docs/notifications.md#microsoft-sentinel) destination and [Wazuh rules](docs/wazuh.md).

## Pick your path

| You are | Start with | What you get |
|---|---|---|
| **A homelab or a researcher** | `DF_PROFILE=research` at install | An SSH honeypot (Cowrie) and protocol decoys that let intruders in and keep whole sessions: commands, passwords (encrypted), replayable shells and the payloads they download, fetched through Tor and never run. Export it all as JSON lines or STIX. |
| **A security team** | The agent on a few servers, with [protocol decoys](docs/protocol-decoys.md) and [breadcrumbs](docs/breadcrumbs.md) | Lateral movement caught at its first step: a planted credential used, a fake file server signed in to, a poisoner answering on the LAN, a decoy host swept. One organization, no tenancy to set up. |
| **An MSSP** | The setup wizard in MSSP mode | Everything above for every client, with tenancy, roles, a client portal, PSA tickets, monthly reports, usage metering and campaigns across clients. |

Not ready to deploy? `DF_DEMO=1` at install fills the console with two demo clients whose hits raise every rule.

## See it

**One sign-in on a fake file server, and you know who and from where.** impacket on workstation NWD-LT-0142 tried the domain account `j.morgan` on a decoy SMB server. The NTLM response was tested against the passwords you planted and not kept. From `deceptionfield demo`.

<a href="docs/screenshots/07-lateral-movement.png"><img src="docs/screenshots/07-lateral-movement.png" alt="The evidence of a critical lateral-movement finding: the user name j.morgan, the domain NORTHWIND and the workstation NWD-LT-0142 of an NTLM sign-in on a decoy SMB server, the client tool impacket, the packet capture and the ATT&amp;CK techniques" width="760"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Incidents that explain themselves</strong><br>
      What happened, how bad it is and what to do, the playbook's steps and what it did, an assignee and notes.<br><br>
      <a href="docs/screenshots/02-incident.png"><img src="docs/screenshots/02-incident.png" alt="An incident page: severity, source, assignee, the explanation, what to do and the playbook checklist"></a>
    </td>
    <td width="50%" valign="top">
      <strong>One queue across all clients</strong><br>
      Severity, state, client, site, source and assignee, from open to resolved.<br><br>
      <a href="docs/screenshots/05-incidents-list.png"><img src="docs/screenshots/05-incidents-list.png" alt="The incident list across clients"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>A client, and what is left to set up</strong><br>
      Everything of one client under one set of tabs: incidents, monitoring, agents, decoys, destinations and settings, with a checklist for whatever the onboarding skipped.<br><br>
      <a href="docs/screenshots/04-client.png"><img src="docs/screenshots/04-client.png" alt="A client's Overview: its tabs, incidents, the Finish setting up checklist and its agents"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Monitoring per client</strong><br>
      The same insights for one client, for your analysts and for the client's own read-only portal.<br><br>
      <a href="docs/screenshots/03-client-monitoring.png"><img src="docs/screenshots/03-client-monitoring.png" alt="A client's monitoring page: figures, findings over time and techniques reached"></a>
    </td>
  </tr>
</table>

**Watch the session back.** A research shell records what the intruder saw and typed. It plays in the evidence, with passwords redacted, and downloads as an asciinema recording.

<a href="docs/screenshots/12-session-replay.png"><img src="docs/screenshots/12-session-replay.png" alt="A Telnet session replayed in the console: the login as root, uname and a wget of a payload" width="760"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>One address, every client it touched</strong><br>
      Where it is, whose network, which blocklists list it, what it did at each client and which sources share its passwords or tools.<br><br>
      <a href="docs/screenshots/08-source.png"><img src="docs/screenshots/08-source.png" alt="A source page for 198.51.100.77: location, network, blocklists and its activity at two clients"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Campaigns across clients</strong><br>
      Sources that used the same tool or tried the same password, compared by keyed digest: the password itself is never shown.<br><br>
      <a href="docs/screenshots/13-campaigns.png"><img src="docs/screenshots/13-campaigns.png" alt="The campaigns page: two sources at two clients sharing a password digest and a tool fingerprint"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Detections you write</strong><br>
      YAML in the console, checked with the line of any mistake, and a backtest over 30 days before you save.<br><br>
      <a href="docs/screenshots/09-detection.png"><img src="docs/screenshots/09-detection.png" alt="The detection editor with a YAML rule and its backtest results"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Playbooks, on when you want them</strong><br>
      Fourteen packs by use case, each on for every client, one client, or in dry run.<br><br>
      <a href="docs/screenshots/11-playbooks.png"><img src="docs/screenshots/11-playbooks.png" alt="Playbook packs grouped by use case, with their steps and actions"></a>
    </td>
  </tr>
</table>

**Evidence of what was asked.** A web app trap's decoy route, the request, the tool's user agent and the technique. Forwarded headers are kept as evidence, never trusted as the client's address.

<a href="docs/screenshots/06-evidence.png"><img src="docs/screenshots/06-evidence.png" alt="A finding's evidence: a request for /.env on a web app trap by Nuclei" width="760"></a>

**The packets, when you turn them on.** With packet capture on for an agent, the attacker's conversation with the decoy is kept encrypted: a pcapng for Wireshark and a transcript in the console, for an MSSP admin only and audited.

<a href="docs/screenshots/10-packet-capture.png"><img src="docs/screenshots/10-packet-capture.png" alt="A finding's packet capture: an SMB negotiate from the attacker and the decoy's answer as a hex and text transcript" width="760"></a>

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>Every setting in the console</strong><br>
      A value in <code>manager.toml</code> pins it and shows locked.<br><br>
      <a href="docs/screenshots/14-settings.png"><img src="docs/screenshots/14-settings.png" alt="Settings, Capture and research: what decoys keep, retention, session recording and packet capture"></a>
    </td>
    <td width="33%" valign="top">
      <strong>Health and backups</strong><br>
      Every service and its version, the database, the queue, the last backup and a diagnostics bundle.<br><br>
      <a href="docs/screenshots/15-health.png"><img src="docs/screenshots/15-health.png" alt="Settings, Health and backups: services running, database up to date, the last backup"></a>
    </td>
    <td width="33%" valign="top">
      <strong>Threat intel by pull</strong><br>
      Campaign windows, MISP and Suricata settings, and feed tokens that read nothing else.<br><br>
      <a href="docs/screenshots/16-feeds.png"><img src="docs/screenshots/16-feeds.png" alt="Settings, Threat intel: campaign window, MISP feed and Suricata rule settings"></a>
    </td>
  </tr>
</table>

## What it does

| | |
|---|---|
| **Protocol decoys** | A sensor or the agent serves [30 decoys](docs/protocol-decoys.md) that speak just enough of a protocol to read who signs in: SSH, SMB, RDP, LDAP, SQL Server, MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, Memcached, the Docker and Kubernetes APIs, Telnet, FTP, SMTP, POP3, SNMP, VNC, Git, MQTT, SIP, IPP printers, DICOM and HL7, ADB, TR-069, and Ollama, OpenAI-compatible and ComfyUI model servers. A Windows domain account on a fake file server is `decoy-lateral-movement`, with its domain, workstation and tool (impacket, NetExec, smbclient). A challenge-response is tested against your planted passwords and never stored. |
| **Decoy hosts and poisoner detection** | The agent claims [addresses no device has](docs/decoy-hosts.md), IPv4 and IPv6, on Linux, Windows and macOS: a sweep or a scan that reaches one is an incident. Every agent asks the LAN for [names that do not exist](docs/name-poisoning.md): an answer means Responder or another LLMNR, NetBIOS or mDNS poisoner. |
| **Breadcrumbs** | [Credentials planted on endpoints](docs/breadcrumbs.md), each copy with its own password, on the agents and accounts you choose, that lead to a decoy: FileZilla, MySQL, SMB, Git and Redis files, `.rdp` files, PuTTY and WinSCP sessions, a marked block in `~/.ssh/config` and marked lines in shell history. Every edit is recorded and removed exactly on withdrawal. |
| **Decoys on endpoints** | One Go agent for Windows, Linux and macOS places decoy files, aged and owned like real ones, and reports when one is changed, renamed, deleted or opened, with the user and process behind it. Deploy it with a one-time token or through your RMM. It follows the manager's version, checks the signature and rolls back a bad update. |
| **Canary tokens** | Links, DNS names and [files](docs/canaries.md#file-tokens) you plant where no agent can go: Word, Excel and PDF documents, a QR code, a Windows folder, a WireGuard profile, a MySQL dump, a kubeconfig with its own decoy API, and an email address. [Reachable](docs/reachability.md) from anywhere through the bundled Caddy or a Cloudflare tunnel, with a self-test. |
| **Web app traps** | A [middleware](docs/web-deception.md) for Python and Node puts decoy routes, a honey cookie and a hidden form field inside your own web application. |
| **Cloud, identity and AI-agent tripwires** | Honey AWS keys, Azure applications, GCP service accounts, Entra users and Active Directory accounts, read from the provider's own logs; Kerberoasting a honey account has its own rule. A decoy MCP server, a honey LLM key, canary documents for automated readers and a decoy agent card. |
| **Research capture** | On by default: commands, sessions and passwords, encrypted for 30 days and revealed only through an audited action. Shells [replay](docs/session-replay.md) in the console. Payload URLs are [fetched through Tor](docs/payload-fetching.md), hashed, typed and checked against URLhaus, never run. Decoys can [reply through a model you host](docs/llm-replies.md). Switch any deployment to `standard`. |
| **Hard to fingerprint** | Each deployment gets a [persona](docs/fingerprinting.md): OS family, service versions, host and domain names, banners and TTL. CI probes every decoy against a suite of known honeypot tells. An optional tarpit holds scanners. |
| **Opt-in packet capture** | Off by default. Per agent, it keeps the packets of the attacker's conversation with a decoy and nothing else, on Linux, macOS and Windows: encrypted, a pcapng download and a transcript, audited. |
| **Who is behind an address** | Every source is [profiled from open data](docs/enrichment.md) the manager downloads: location, network, hosting or Tor exit, and the open blocklists that list it. No address is sent to a lookup service. |
| **Across every client** | The [source view](docs/sources.md) shows everything one address touched; [campaigns](docs/campaigns.md) group sources that share a tool or a password; [insights](docs/insights.md) chart it all. A client's own people see only their own. |
| **Incidents, not event streams** | Rules with severities and ATT&CK techniques group findings into incidents. Each explains itself: what happened, how bad, what to do. Assign it, add notes, mark a source as expected for a day, a week or for good. |
| **Detections and playbooks** | [Detections in YAML](docs/detections.md), in the console or in Git, backtested on 30 days. [Fourteen playbook packs](docs/playbook-packs.md): a checklist on the incident and safe automation (raise severity, notify, open a ticket, tag, quiet repeats). Nothing touches a client's systems. |
| **Notifications and tickets** | Webhook, Slack, Microsoft Teams, email, PagerDuty, Opsgenie, syslog, Splunk HEC, Microsoft Sentinel and Elasticsearch. One ticket per incident in ConnectWise, Autotask or HaloPSA. Every notice carries an OCSF Detection Finding. |
| **Sharing by pull only** | [Blocklists](docs/feeds.md) for Palo Alto, FortiGate and pfSense, a MISP feed, Suricata rules and Prometheus metrics with a Grafana dashboard, each read with a token that reads nothing else. Nothing is pushed. |
| **Multi-client by design** | Organization, clients and sites, roles at each level, per-client routing, quotas, an audit log and tenant isolation tested route by route. A read-only portal for the client's own people. |
| **Run from the console** | [Every setting](docs/configuration.md) in Settings, a value in `manager.toml` pins it. [A second factor](docs/sign-in.md) (authenticator app or passkey) for every local account. [Scheduled backups, an install health page and a diagnostics bundle](docs/backups.md). Agent health with a history. |
| **Reports, metering, API** | A white-label monthly PDF per client, emailed on schedule; a usage export as JSON or CSV; a versioned [REST API](docs/api.md) and an [MCP server](docs/mcp.md) under the same roles. Optional [AI summaries](docs/ai.md), off by default. |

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
    P[Caddy or a Cloudflare tunnel<br>optional] --> I[Ingress]
    I --> M[Manager<br>API, console, rules]
    M --- DB[(PostgreSQL)]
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

The manager and the database have no route to the internet. Only the workers send outbound, to destinations you approve. See [Architecture](docs/architecture.md) and the [threat model](docs/threat-model.md).

## Quick start

You need Linux with Docker (Compose v2) and curl.

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.4/install.sh | sh
```

The installer pulls the signed image, starts PostgreSQL, the manager, the workers, a sensor and the backup service in `~/deceptionfield`, bound to `127.0.0.1`, and prints a one-time setup code:

```
Open http://127.0.0.1:19720/app/setup and enter this setup code: <code>
```

The setup wizard has four steps: the first administrator and their second factor, your brand, a Slack or Teams channel for alerts (a real destination), and done. Then add a client in three steps: who it is, one install command, and the same screen shows the agent connect and your test request arrive. Anything you skip waits on the client's **Finish setting up** checklist. To see a detection end to end, open `http://127.0.0.1:19721/build-inventory` and watch the request appear in the console.

| Option | What it does |
|---|---|
| `DF_DEMO=1` | Two demo clients whose hits raise every rule |
| `DF_PROFILE=research` | Adds the SSH honeypot (Cowrie) |
| `DF_CAPTURE=standard` | Keeps no cleartext passwords or sessions anywhere |
| `DF_PUBLIC_HOST=df.example.com` | Caddy on ports 80 and 443 with automatic HTTPS, so tokens are reachable from the internet |
| `DF_TUNNEL=1 DF_TUNNEL_TOKEN=...` | A Cloudflare named tunnel instead of open ports |

Put options before `sh`: `curl ... | DF_DEMO=1 sh`. [Install](docs/install.md) covers every option, the optional services, building the image from a checkout and verifying a release.

### Upgrading

The console tells administrators when a newer release is out, with these steps ([Updates](docs/backups.md#updates)). Back up first (Settings → Health and backups → **Back up now**, or see [Backups](docs/backups.md)), set `DF_VERSION` in `~/deceptionfield/.env`, then:

```sh
cd ~/deceptionfield
docker compose pull
docker compose run --rm manager --config /config/manager.toml migrate
docker compose up -d
```

From 0.2.3, every local account sets a second factor at its next sign-in, research capture becomes the default, and settings move into the console (values in `manager.toml` keep working, as pins). Agents from 0.2.3 keep running; replace their binary once to get the new decoys, and from then on they update themselves. Read [Upgrading from 0.2.3](CHANGELOG.md#upgrading-from-023) first.

## Not yet verified on real systems

No known defect is open. 0.2.4 was upgraded in place from 0.2.4rc2 with its data, and every gap an MSSP reported from running that release was shown on the old version and shown closed on the new one, with the real clients and systems concerned: MySQL and MariaDB, OpenSSH, Wazuh, Samba, systemd ([verification](docs/verification.md)).

*Final* does not mean everything was tried everywhere. Ten checks need systems a container or a CI runner cannot stand in for, and [have a runbook each](docs/verification.md#on-your-own-systems-what-is-not-verified-yet): Let's Encrypt and a Cloudflare tunnel on a public server, agent updates through the Windows service and launchd, decoy hosts on a live LAN, macOS file-open detection, registry breadcrumbs for real users, Microsoft Sentinel in Azure, MISP and firewalls pulling the feeds, a hardware security key, and managers on hosts of their own. If you run one, tell us what you saw.

## Roadmap

Next, after 0.2.4:

- The newest MCP protocol revision, alongside the one supported today.
- AI-assisted decoy planning that tailors each client's plan to its environment.
- The new decoy surfaces in the coverage score.

Follow progress in [the roadmap](docs/roadmap.md). **Design partners wanted:** if you run a managed security service and want to deploy Deceptionfield on real client environments, [open an issue](https://github.com/ahmadjehad2000/deceptionfield/issues/new).

## Documentation

**Run it**

- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Verification](docs/verification.md) · [Changelog](CHANGELOG.md)
- [Signing in and second factors](docs/sign-in.md) · [Reachable tokens](docs/reachability.md) · [Backups, health and diagnostics](docs/backups.md)
- [High availability](docs/high-availability.md) · [Scale](docs/scale.md) · [Threat model](docs/threat-model.md) · [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) · [Support](SUPPORT.md)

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

The [wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki) has the administrator and system guides: day-to-day tasks, runbooks and reference.

## Security

Deceptionfield is built to sit inside the networks it protects. Tenants are isolated from each other and every route is tested for it. Every local account has a second factor. Secrets live in files on your host or, when typed in the console, encrypted in the database, and never appear in logs or API answers. Only the workers reach approved outside destinations. CI scans the code, dependencies and image (govulncheck, gosec, pip-audit, npm audit, Trivy, OpenSSF Scorecard) and fuzzes every decoy parser. There has been no third-party audit. The [threat model](docs/threat-model.md) says what is and is not protected. To report a vulnerability privately, see the [security policy](SECURITY.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the tests and how to run a stack from a checkout. Please read the [code of conduct](CODE_OF_CONDUCT.md).

## License

Free software under the [AGPL-3.0](LICENSE): every feature is in the open edition, with no paid tier. You can use, modify and run it, including to provide a service to your clients. If you offer a modified version over a network, you must make its source available to its users. [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) answers the usual questions (it is not legal advice).
