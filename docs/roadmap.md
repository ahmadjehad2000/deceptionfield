# Roadmap

Deceptionfield is a complete deception platform today, and every part of it is in the open-source edition. This page lists what ships in the current release and what comes next.

## What ships today

**Multi-tenant core**

- One organization, many clients, many sites, with tenant isolation enforced on every route and an append-only audit log. See [Architecture](architecture.md).
- Roles for the MSSP, for each client and for each site, including a read-only client portal.
- A REST API with an OpenAPI description, and API tokens that act under their user's role. See [REST API](api.md).
- A setup wizard and a client onboarding wizard in the console, which watches the agent connect and the first test arrive, and a **Finish setting up** list on each client's page. See [Console](console.md).
- A second factor (an authenticator app or a passkey) for every local account, and single sign-on. See [Signing in](sign-in.md).
- Every setting the manager reads while it runs is edited in the console, or pinned in `manager.toml`. See [Configuration](configuration.md#settings-in-the-console).

**Decoys everywhere an intruder looks**

- Limits that hold when one part is taken over: decoys that open no connection, a machine's own limits and its own log of hits, an alarm for a copied credential. See [Threat model](threat-model.md).
- A single-binary Go agent for Windows, Linux and macOS with network decoys and endpoint decoy files, and a Docker sensor. See [Agent](agent.md).
- Evidence of what the source did: a network decoy keeps the request, the user name of a sign-in tried (the password as a keyed fingerprint, or with research capture its cleartext, encrypted) and the first bytes of a connection, bounded and made harmless on the host. See [What a decoy keeps](agent.md#what-a-decoy-keeps).
- Deployment scripts for the common RMM products, and a Windows service. See [Deploy with an RMM](rmm.md).
- URL and DNS canary tokens. See [Canary tokens](canaries.md).
- Honey AWS keys, Azure applications and GCP keys, read from the providers' own logs. See [Cloud tripwires](cloud-tripwires.md).
- Honey Entra and Active Directory accounts. See [Identity tripwires](identity-tripwires.md).
- Tripwires for AI agents: a decoy MCP tool server, a honey LLM API key, canary documents and a decoy agent card. See [AI-agent tripwires](ai-agent-tripwires.md).
- Twenty-nine protocol decoys, from SMB, Remote Desktop, LDAP, SQL Server, MySQL and Redis to Elasticsearch, the Docker Engine API, printers, DICOM and HL7, and AI model servers, with client fingerprints and challenge-responses tested against planted passwords and never stored. See [Protocol decoys](protocol-decoys.md).
- Decoys that do not look alike: each sensor's decoys claim their own OS, versions, host names and domain, and tarpits hold scanners. See [Fingerprint resistance](fingerprinting.md).
- Breadcrumbs: credential files on endpoints that lead to a protocol decoy and name the host they were read on. See [Breadcrumbs](breadcrumbs.md).
- Decoy hosts claimed on the LAN by Linux, Windows and macOS agents, IPv4 or IPv6, and detection of LLMNR, NetBIOS and mDNS poisoners. See [Decoy hosts](decoy-hosts.md) and [Name poisoning detection](name-poisoning.md).
- File tokens (Word, Excel, PDF, QR code, Windows folder, WireGuard, MySQL dump, kubeconfig, email) and web app traps for Python and Node applications. See [Canary tokens](canaries.md#file-tokens) and [Web app deception](web-deception.md).
- Research capture, on by default: whole sessions through Cowrie, passwords encrypted for a limited time, payloads fetched through Tor and kept unrun, and a JSON lines or CSV export. See [Research capture](research.md). Shell sessions replay in the console. See [Session replay](session-replay.md).
- Trails: what lies in one decoy leads to the next, with a password that says where it was read, and decoys that remember what a visitor did. See [Trails](trails.md).
- A verdict on each incident whether an AI agent is behind it, and an intranet without an end to keep one busy. See [When the attacker is an AI agent](ai-attackers.md).

**One incident, delivered where you work**

- Every rule has a severity and MITRE ATT&CK techniques, and findings from one source are grouped into one incident with a fixed playbook. Thirty-three rules, from `decoy-service-data` (low) to `decoy-lateral-movement` and `breadcrumb-followed` (critical). See [Architecture](architecture.md#rules-and-incidents).
- An evidence panel and API for every finding: what was touched, by whom, and what they sent. See [Finding evidence](api.md#finding-evidence).
- Notices to webhook, Slack, Teams, email, PagerDuty, Opsgenie, syslog, Splunk and Microsoft Sentinel, with per-client routing and an OCSF Detection Finding in every notice. See [Notifications and integrations](notifications.md).
- One PSA ticket per incident in ConnectWise, Autotask or HaloPSA.
- An MSSP dashboard that ranks clients by what needs attention, and a monitoring page per client. See [Monitoring](monitoring.md).
- Incidents worked as a team: assignment, notes and sources marked as expected. See [Console](console.md#incidents).

**Investigation and response**

- Every source address profiled from open data the manager downloads (location, network, hosting or Tor, open blocklists), with reverse DNS through Tor; no address is sent to a lookup service. See [Source enrichment](enrichment.md).
- A source view: everything one address touched across all clients, and the sources related to it. See [Sources](sources.md).
- Insights on the dashboard and in each client's portal: trends, an ATT&CK heat map, the kill chain, a world map and cross-client campaigns. See [Insights](insights.md).
- Custom detections in YAML, written in the console or kept in files, backtested, validated in CI. See [Custom detections](detections.md).
- Fifteen playbook packs with checklists and safe automation, turned on per organization or client. See [Playbook packs](playbook-packs.md).
- Agent health on every sync, and opt-in packet capture on Linux, macOS and Windows agents. See [Agent](agent.md#health-and-status) and [Packet capture](packet-capture.md).
- Campaigns: sources across every client grouped by a shared tool or password. See [Campaigns](campaigns.md).
- Pull-only feeds of what the decoys saw: firewall blocklists, a MISP feed, Suricata rules and Prometheus metrics. See [Feeds](feeds.md).

**Keeping it running**

- Tokens reachable from the internet through a bundled Caddy or a Cloudflare tunnel, with a self-test. See [Reachability](reachability.md).
- Daily backups, an install health page and a diagnostics download. See [Backups](backups.md).
- Agents that update themselves from the manager and roll back on failure. See [Agent](agent.md#automatic-updates).
- Health history and health notices for sensors, decoys and destinations. See [Monitoring](monitoring.md#health-history).

**Reporting and billing**

- A white-label PDF report per client and month, emailed to the client's recipients if you like. See [Monthly client reports](reports.md).
- Usage per client and day, exported per month as JSON or CSV. See [Usage metering](usage-metering.md).

**AI, on your terms**

- Optional incident summaries from Ollama or any OpenAI-compatible server, off by default, switched on per client, with client data replaced by placeholders and a daily budget per client. See [AI summaries](ai.md).
- An MCP server that gives AI clients incidents, coverage and token creation under an API token's own role. See [MCP server](mcp.md).
- Decoys that answer with a self-hosted model where their script runs out, never a hosted one. See [Decoy replies](llm-replies.md).

## What comes next

- **The manager in parts.** An account in the database for each service with only its own rights, and `manager.key` only where it is needed; a command that replaces that key; an agent's credential that is tied to its machine and never travels.
- **Design partners.** Deployments with MSSPs and MSPs on real client environments, with their feedback shaping the releases that follow. If you run a managed security service and want to take part, open an issue.
- **More destinations.** SMS, next to the destinations above.
- **Sigma import.** Translating Sigma rules whose log sources map to decoy events, next to the Sigma-like YAML today.
- **Packet capture on the Docker sensor**, next to the agents.
- **Reports.** Per-site reports.
- **MCP.** The newest protocol revision, next to the revision supported today.
- **Coverage for the new surfaces.** Protocol decoys, decoy hosts, the poison watch and web app traps in the coverage score; today they are shown, not scored.
- **Published SDK packages.** The web app trap middleware on PyPI and npm, next to the release archives.
- **AI-assisted decoy planning.** Plans tailored to each client's environment.

The order may change as design partners tell us what matters most to them.
