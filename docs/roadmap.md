# Roadmap

Deceptionfield is a complete deception platform today, and every part of it is in the open-source edition. This page lists what ships in the current release and what comes next. [Verification](verification.md) records how each part is checked.

## What ships today

**Multi-tenant core**

- One organization, many clients, many sites, with tenant isolation enforced on every route and an append-only audit log. See [Architecture](architecture.md).
- Roles for the MSSP, for each client and for each site, including a read-only client portal.
- A REST API with an OpenAPI description, and API tokens that act under their user's role. See [REST API](api.md).
- A setup wizard and a client onboarding wizard in the console. See [Console](console.md).

**Decoys everywhere an intruder looks**

- A single-binary Go agent for Windows, Linux and macOS with network decoys and endpoint decoy files, and a Docker sensor. See [Agent](agent.md).
- Evidence of what the source did: a network decoy keeps the request, the user name of a sign-in tried (the password as a keyed fingerprint, or with research capture its cleartext, encrypted) and the first bytes of a connection, bounded and made harmless on the host. See [What a decoy keeps](agent.md#what-a-decoy-keeps).
- Deployment scripts for the common RMM products, and a Windows service. See [Deploy with an RMM](rmm.md).
- URL and DNS canary tokens. See [Canary tokens](canaries.md).
- Honey AWS keys, Azure applications and GCP keys, read from the providers' own logs. See [Cloud tripwires](cloud-tripwires.md).
- Honey Entra and Active Directory accounts. See [Identity tripwires](identity-tripwires.md).
- Tripwires for AI agents: a decoy MCP tool server, a honey LLM API key, canary documents and a decoy agent card. See [AI-agent tripwires](ai-agent-tripwires.md).
- Protocol decoys for SMB, Remote Desktop, LDAP, SQL Server, MySQL, Redis, Telnet, FTP, SNMP, VNC, Git and the Kubernetes API, with client fingerprints and challenge-responses tested against planted passwords and never stored. See [Protocol decoys](protocol-decoys.md).
- Breadcrumbs: credential files on endpoints that lead to a protocol decoy and name the host they were read on. See [Breadcrumbs](breadcrumbs.md).
- Decoy hosts claimed on the LAN by a Linux agent, and detection of LLMNR, NetBIOS and mDNS poisoners. See [Decoy hosts](decoy-hosts.md) and [Name poisoning detection](name-poisoning.md).
- File tokens (Word, Excel, PDF, QR code, Windows folder, WireGuard, MySQL dump, kubeconfig, email) and web app traps for Python and Node applications. See [Canary tokens](canaries.md#file-tokens) and [Web app deception](web-deception.md).
- Research capture, on by default: whole sessions through Cowrie, passwords encrypted for a limited time, payloads fetched through Tor and kept unrun, and a JSON lines or CSV export. See [Research capture](research.md).

**One incident, delivered where you work**

- Every rule has a severity and MITRE ATT&CK techniques, and findings from one source are grouped into one incident with a fixed playbook. Thirty rules, from `decoy-service-data` (low) to `decoy-lateral-movement` and `breadcrumb-followed` (critical). See [Architecture](architecture.md#rules-and-incidents).
- An evidence panel and API for every finding: what was touched, by whom, and what they sent. See [Finding evidence](api.md#finding-evidence).
- Notices to webhook, Slack, Teams, email, PagerDuty, Opsgenie, syslog and Splunk, with per-client routing and an OCSF Detection Finding in every notice. See [Notifications and integrations](notifications.md).
- One PSA ticket per incident in ConnectWise, Autotask or HaloPSA.
- An MSSP dashboard that ranks clients by what needs attention, and a monitoring page per client. See [Monitoring](monitoring.md).

**Investigation and response**

- Every source address profiled from open data the manager downloads (location, network, hosting or Tor, open blocklists), with reverse DNS through Tor; no address is sent to a lookup service. See [Source enrichment](enrichment.md).
- A source view: everything one address touched across all clients, and the sources related to it. See [Sources](sources.md).
- Insights on the dashboard and in each client's portal: trends, an ATT&CK heat map, the kill chain, a world map and cross-client campaigns. See [Insights](insights.md).
- Custom detections in YAML, written in the console or kept in files, backtested, validated in CI. See [Custom detections](detections.md).
- Fourteen playbook packs with checklists and safe automation, turned on per organization or client. See [Playbook packs](playbook-packs.md).
- Agent health on every sync, and opt-in packet capture on Linux, macOS and Windows agents. See [Agent](agent.md#health-and-status) and [Packet capture](packet-capture.md).

**Reporting and billing**

- A white-label PDF report per client and month. See [Monthly client reports](reports.md).
- Usage per client and day, exported per month as JSON or CSV. See [Usage metering](usage-metering.md).

**AI, on your terms**

- Optional incident summaries from Ollama or any OpenAI-compatible server, off by default, switched on per client, with client data replaced by placeholders and a daily budget per client. See [AI summaries](ai.md).
- An MCP server that gives AI clients incidents, coverage and token creation under an API token's own role. See [MCP server](mcp.md).

## What comes next

- **Design partners.** Deployments with MSSPs and MSPs on real client environments, with their feedback shaping the releases that follow. If you run a managed security service and want to take part, open an issue.
- **More destinations.** Microsoft Sentinel and SMS, next to the destinations above.
- **Health over time.** History and alerting for sensor, decoy and delivery health.
- **Sigma import.** Translating Sigma rules whose log sources map to decoy events, next to the Sigma-like YAML today.
- **Packet capture on the Docker sensor**, next to the agents.
- **Reports.** Scheduled email delivery and per-site reports.
- **Agent updates.** Updating enrolled agents from the manager.
- **macOS.** Open detection for decoy files, next to the drift detection there today.
- **MCP.** The newest protocol revision, next to the revision supported today.
- **Decoy hosts beyond Linux.** Claiming addresses from Windows and macOS agents, and IPv6.
- **Coverage for the new surfaces.** Protocol decoys, decoy hosts, the poison watch and web app traps in the coverage score; today they are shown, not scored.
- **Published SDK packages.** The web app trap middleware on PyPI and npm, next to the release archives.
- **AI-assisted decoy planning.** Plans tailored to each client's environment.

The order may change as design partners tell us what matters most to them.
