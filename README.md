<p align="center">
  <img src="assets/lockup-ember.svg" alt="deceptionfield" width="420">
</p>

<p align="center">
  <strong>Open-source deception for MSSPs and small security teams.</strong><br>
  Plant decoys nobody should touch. When someone does, get one incident that says what happened, how bad it is and what to do.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Status: 2.0 pre-release" src="https://img.shields.io/badge/status-2.0%20pre--release-orange">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-Docker%20Compose-2496ED">
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB">
  <img alt="Go agent" src="https://img.shields.io/badge/agent-Go-00ADD8">
</p>

---

## Why deception

Most detection has to tell an attacker apart from thousands of legitimate users doing similar things. A decoy does not have that problem. Nobody has a reason to open the fake payroll export, sign in as the service account that no service uses, call the cloud key that opens nothing, or connect to the server that does not exist. One touch is a signal, and it arrives early: while the intruder is still looking around.

deceptionfield (formerly Rusefield) gives you that signal without a vendor, a cloud account or a per-seat price. You run it yourself. It is built for a provider that looks after many clients, and works the same for one organization.

## What it does

| | |
|---|---|
| **Decoys on the network** | A sensor or the agent serves decoy documents over HTTP and HTTPS and TCP service banners, and records who asked. An optional isolated SSH decoy (Cowrie) is included. |
| **Decoys on endpoints** | One Go agent for Windows, Linux and macOS places decoy files and reports when a process opens, changes or deletes them. Deploy it with a one-time token or through your RMM. |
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

You need Linux with Docker (Compose v2), git and curl.

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield.git
cd deceptionfield
docker build -t deceptionfield:dev .
DF_IMAGE=deceptionfield DF_VERSION=dev ./install.sh
```

The installer starts PostgreSQL, the manager, a worker and a sensor in `~/deceptionfield`, bound to `127.0.0.1`, and prints a one-time setup code:

```
Open http://127.0.0.1:19720/app/setup and enter this setup code: <code>
```

Open that address, create the first administrator, and the setup wizard takes you through your organization, a first client and its first decoys. To see a detection end to end, open `http://127.0.0.1:19721/build-inventory`: the sample decoy is there, and the request appears in the console.

There are no published images or tagged releases of 2.0 yet, so the image is built from the checkout. [Install](docs/install.md) has the options and the optional services.

## Status

This is a **2.0 pre-release**. Read this before you rely on it.

- Everything in the table above is built and covered by the test suite: about 1,600 Python tests and 260 console tests, run against PostgreSQL and local stand-ins for every outside service.
- It has **not** yet been run against real vendor services: no real Slack, PSA, AWS account, Entra tenant, domain controller or AI provider. The request shapes follow the vendors' documentation.
- The MCP server speaks protocol revision 2025-11-25. Clients that speak only a later revision cannot connect yet.
- An upgrade path from 1.x exists and is documented; treat it as untested on production data.

[The roadmap](docs/roadmap.md) says exactly what each phase built and what was and was not verified.

## Documentation

**Run it**

- [Install](docs/install.md) · [Configuration](docs/configuration.md) · [Upgrading from 1.x](docs/upgrade-from-1x.md) · [Architecture](docs/architecture.md)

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

deceptionfield is a security tool that listens on your network, so its own posture matters.

- Secrets (API keys, webhook URLs, PSA credentials) live in files on the host. They are never stored in the database, logged, audited or returned by the API.
- Outbound requests go through an SSRF guard, and only to destinations whose host an administrator has approved in the host configuration.
- Decoy endpoints answer an unknown or disabled token exactly like a path that never existed.
- Honey credentials are bait and must open nothing. The guides say how to create each one powerless.

Report a vulnerability privately: see the [security policy](SECURITY.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the tests and how to run a stack from a checkout. Please read the [code of conduct](CODE_OF_CONDUCT.md).

## License

[AGPL-3.0](LICENSE). You can use, modify and run it, including to provide a service to your clients. If you offer a modified version over a network, you must make its source available to its users.
