<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-ember.svg">
    <img src="assets/lockup-ember-ink.svg" alt="Deceptionfield" width="460">
  </picture>
</p>

<p align="center">
  <strong>The open-source deception platform for MSSPs and security teams.</strong><br>
  Plant decoys nobody should touch. The moment someone does, you get one clear incident: what happened, how serious it is and what to do next.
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

## What it does

| | |
|---|---|
| **Decoys on the network** | A sensor or the agent serves decoy documents over HTTP and HTTPS and TCP service banners, and records who asked and what they sent: the request, the user name of a sign-in tried (the password as a keyed fingerprint and a shape; with research capture, the default, its cleartext encrypted for a limited time) and the first bytes of a connection. A sign-in tried on a decoy raises the rule `decoy-credential-tried`, and data sent to a decoy TCP service raises `decoy-service-data`. An optional isolated SSH decoy (Cowrie) is included. |
| **Decoys on endpoints** | One Go agent for Windows, Linux and macOS places decoy files and reports the moment one is tampered with: changed, renamed or deleted on every platform, and opened on Windows and Linux, with the user and process behind it. Deploy it with a one-time token or through your RMM. |
| **Canary tokens** | Links and DNS names you plant where no agent can go: a wiki page, a password vault entry, a config file. |
| **Cloud and identity tripwires** | Honey AWS keys, Azure applications, GCP service accounts, Entra users and Active Directory accounts. Use is read from the provider's own logs, or sent by a signed forwarder on a domain controller. Kerberoasting a honey account raises its own rule. |
| **AI-agent tripwires** | A decoy MCP tool server, a honey LLM API key with its own endpoint, canary documents that tell an automated reader to call home, and a decoy agent card. They catch an intruder driving an agent, and an agent that follows instructions it found in what it read. |
| **Incidents, not event streams** | Rules with severities and MITRE ATT&CK techniques group findings into incidents. Each incident explains itself from a fixed playbook: what happened, how bad, what to do next. |
| **Notifications and tickets** | Webhook, Slack, Microsoft Teams, email, PagerDuty, Opsgenie, syslog, Splunk HEC and Elasticsearch. One ticket per incident in ConnectWise, Autotask or HaloPSA, updated as the incident moves. Every notice carries an OCSF Detection Finding. |
| **Multi-client by design** | Organization, clients and sites, with roles at each level, per-client routing, quotas, an audit log and tenant isolation that is tested route by route. |
| **MSSP dashboard and client portal** | Clients ranked by what needs attention; health of sensors, decoys, coverage and deliveries derived on request; a read-only portal for the client's own people. |
| **Reports and metering** | A white-label monthly PDF per client, and a usage export (events, peak sensors, decoys and tokens per month) as JSON or CSV. |
| **API and MCP** | A versioned REST API with tokens, and an MCP server that gives an AI client the same data under the same roles. |
| **Optional AI summaries** | Off by default. Point it at Ollama or any OpenAI-compatible server and switch it on per client. Client data is replaced by placeholders before it goes to a provider you do not run. Everything works with AI off. |

## See it

**Every client, ranked by what needs attention.** The dashboard shows the worst open severity, open incidents, coverage and anything wrong with sensors, decoys or deliveries.

![The MSSP dashboard: clients ranked by worst open severity, with coverage and health](docs/screenshots/01-dashboard.png)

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

## How it fits together

```mermaid
flowchart LR
  subgraph Client environments
    A[Go agent<br>decoy files + listeners]
    S[Docker sensor<br>HTTP / TCP / SSH decoys]
    T[Canary tokens<br>links, DNS, honey credentials,<br>AI-agent lures]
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
  W --> N[Slack, Teams, email, PagerDuty,<br>Opsgenie, SIEM, PSA]
  M --> U[Console, client portal,<br>REST API, MCP]
```

The manager and the database have no route to the internet. Only the workers send outbound, to destinations the host configuration approves. See [Architecture](docs/architecture.md).

## Quick start

You need Linux with Docker (Compose v2) and curl.

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.3/install.sh | sh
```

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

The [changelog](CHANGELOG.md) lists what each release changes and anything to do beyond these steps. From 0.2.2 to 0.2.3 there is nothing else: no database change, and enrolled agents keep running.

## Free and open source

Deceptionfield is free software under the [AGPL-3.0](LICENSE). Every feature is in the open edition: there is no paid tier and nothing is held back.

## Roadmap

Deceptionfield delivers the full platform above today. Next on the list:

- The newest MCP protocol revision, alongside the revision supported today.
- AI-assisted decoy planning that tailors each client's plan to its environment.

Follow progress in [the roadmap](docs/roadmap.md).

**Design partners wanted.** If you run a managed security service and want to deploy Deceptionfield on real client environments, with your feedback shaping the next releases, [open an issue](https://github.com/ahmadjehad2000/deceptionfield/issues/new).

## Documentation

**Run it**

- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Architecture](docs/architecture.md) · [Verification](docs/verification.md) · [Changelog](CHANGELOG.md)

**Deploy decoys**

- [Agent](docs/agent.md) · [Deploy with an RMM](docs/rmm.md) · [Canary tokens](docs/canaries.md)
- [Cloud tripwires](docs/cloud-tripwires.md) · [Identity tripwires](docs/identity-tripwires.md) · [AI-agent tripwires](docs/ai-agent-tripwires.md)

**Operate it**

- [Console](docs/console.md) · [Monitoring](docs/monitoring.md) · [Notifications and integrations](docs/notifications.md)
- [Monthly client reports](docs/reports.md) · [Usage metering](docs/usage-metering.md)

**Extend it**

- [REST API](docs/api.md) · [MCP server](docs/mcp.md) · [AI summaries](docs/ai.md)

The [wiki](https://github.com/ahmadjehad2000/deceptionfield/wiki) has the administrator and system guides: day-to-day tasks, runbooks and reference.

## Security

Deceptionfield is built to sit safely inside the networks it protects: tenants are isolated from each other, secrets stay in files on your host and never enter the database, logs or API, and only the workers can reach approved outside destinations. To report a vulnerability privately, see the [security policy](SECURITY.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the tests and how to run a stack from a checkout. Please read the [code of conduct](CODE_OF_CONDUCT.md).

## License

[AGPL-3.0](LICENSE). You can use, modify and run it, including to provide a service to your clients. If you offer a modified version over a network, you must make its source available to its users.
