# Threat model

What Deceptionfield protects, from whom, where the trust boundaries are, and what is left to you. It is written for the people who run it and for reviewers; it is our own analysis, **not a third-party audit**, and no such audit has been done.

## What is worth attacking

| Asset | Where it lives | Why it matters |
|---|---|---|
| Incidents, findings, evidence | PostgreSQL | What an intruder did at every client: an attacker learns what was noticed; a client's confidential data is in it |
| Cleartext passwords captured for research | PostgreSQL, encrypted under a key derived from `manager.key` | Real credentials an intruder tried, sometimes a client's own |
| Payload samples | `samples/` volume, gzipped, never run | Live malware |
| Packet captures | `captures/` volume | Decoy traffic, which can hold credentials |
| `manager.key` | `DF_HOME/manager` | Signs sessions and tokens, derives every encryption key |
| Secrets typed in Settings | PostgreSQL, encrypted under `manager.key` | Destination, AI, cloud and PSA credentials |
| Sensor and agent credentials | The agent host (digest only on the manager) | Lets a host post events as that sensor |
| Feed and API tokens | Digest only on the manager | Read access to exports or the API |
| Backups | `DF_HOME/backups` | Everything above in one file |

## Who attacks it

1. **An intruder on a client network** who finds a decoy. The decoys exist to be touched by this person. They will send hostile input to every listener and may try to fingerprint, crash or pivot through the agent.
2. **An intruder who has compromised an agent host.** They hold that sensor's credential and can read the agent's files.
3. **Someone on the internet** reaching the public token paths (`/c`, `/d`, `/k`, ...), agent sync, or the console if you published it.
   **Any of these three may be a program.** AI agents attack at the pace of a machine and read like a person: [When the attacker is an AI agent](ai-attackers.md).
4. **A client user** with a portal account, trying to see another client or to act beyond their role.
5. **An MSSP staff member** with more access than their role should give, or whose account is taken over.
6. **A compromised dependency or release** (supply chain).
7. **A third party Deceptionfield talks to**: a destination, an AI provider, a cloud API, a MISP instance pulling the feed.

## Trust boundaries and what holds them

**Decoys and the agent (1, 2).**
- Every decoy parser reads at most a fixed number of bytes per round and rounds per connection, with deadlines (`protoReadMax`, `protoRounds`; research capture extends them). Each parser has a Go fuzz target that CI runs.
- What lies in a decoy names only other decoys of the same site, with passwords that open nothing real ([Trails](trails.md)). An agent gets fingerprints of the passwords that open its own decoys, never one that lies on another machine.
- Decoys never execute input. The fake shell answers from tables; "downloads" are recorded, then fetched (if you turned fetching on) by a separate worker through Tor, never on the agent.
- The agent uses only Go's standard library (CI fails on any `golang.org/x` import), runs no interpreter, and sends only what the contract allows: the manager validates every event (`contracts.py`, `extra="forbid"`, size caps) and refuses the rest.
- An agent's credential can post events only for its own sensor and site. A compromised agent can lie about its own decoys (fake hits, noise); it cannot read the manager, other clients or other sensors' data, nor fill the manager's database with files it never finishes ([limits](research.md#files-written-to-the-smb-decoy)), nor hold an update for other clients. A blocklist can ask for [a second witness](feeds.md#firewall-blocklists) before one agent's word has an address blocked.
- **A copied credential** works from another machine, and is noticed when the real agent talks again after it ([One credential, one machine](agent.md#one-credential-one-machine)). It is not tied to the machine: a copy used only while the real agent is off, or together with a number read from the running agent's memory, is not seen.
- An agent that is stopped or stands still is noticed: it says goodbye, is silent, or is ended and started again by the system.
- The network decoys run in a process with no user, capability or file of the host ([The decoys' own process](agent.md#the-decoys-own-process)). A flaw in one gives that process: it can invent hits on its own decoys and listen in on them. On Linux it can open no connection: the kernel refuses it every socket that the agent did not hand it, and what remains is a UDP decoy that sends packets from its own port. On Windows and macOS it can reach the network from the host as any program there can. It can add at most 1,024 small key files to the agent's folder. What it does not give is root, the agent's credential or a file, and what it says to the agent is bounded and fuzzed (`FuzzLink`).
- A flaw in the kernel, in the watch for name poisoning or in the packet capture's filter is not held by that.
- Personas and timing jitter make decoys harder to fingerprint ([Fingerprint resistance](fingerprinting.md)); they do not make it impossible. Assume a careful intruder can tell, eventually.

**The manager, for the agents.** Its hold on them is limited in the agent itself ([What a manager can make it do](agent.md#what-a-manager-can-make-it-do)): no program that is not signed with a key kept offline, no older release, no file that runs, nothing in a profile but breadcrumbs. The machine's owner can [forbid more](agent.md#what-this-machine-allows), and have each hit [written on the machine too](agent.md#the-machines-own-log-of-hits), so that whoever holds the manager does not hold the silence. What remains is in [If the manager is taken over](compromise.md).

**The manager's public surface (3).**
- What comes through Caddy or the tunnel meets a process without console, API or sign-in page. It shares the database and `manager.key` with the manager: this separates code and load, not secrets. The workers share both too. An account with only its own rights for each service is [next](roadmap.md).
- Only token paths, agent sync and downloads are published by the bundled Caddy unless you add the console (`DF_PUBLIC_CONSOLE=1`).
- Token hits are recorded, never trusted for anything else. A hit through an untrusted proxy is credited to the proxy, not to a forged `X-Forwarded-For`.
- The console needs a password and a second factor for every local account (TOTP or a passkey), or your SSO.

**Tenancy (4, 5).**
- Every API query is scoped by `access.site_roles`; what a caller may not see answers 404, not 403, so its existence is not confirmed. Tests walk every route as every role.
- Client portal roles are read-only for MSSP data; client admins manage only their own client.
- Cross-client views (Sources across clients, Campaigns, feeds) are for MSSP roles only, and feeds never name clients.
- Revealing a captured password, downloading a payload or a capture are MSSP-admin only and audited one by one.
- Every change of settings, roles, destinations, tokens, deployments and incidents is in the audit log. A test walks every writing route of the API and fails for one that leaves no entry.
- What gives lasting access needs a second factor given in the last 15 minutes: API and feed tokens, further second factors and recovery codes, invitations of client admins, and turning an MSSP admin off. A session somebody else got hold of is [not enough](sign-in.md#what-needs-a-recent-second-factor).

- One MSSP admin account alone cannot show captured passwords, change where updates come from, where the manager is reached or push an update to everybody, nor turn another admin off, once [a second admin approves](approvals.md) is on. The other one reads what is there now and what it would be. It is off by default, because it needs two.
- What makes the deception quieter is [told to the organization's destinations](approvals.md#what-makes-it-quieter), by name, and no setting turns that off.
- The console can be limited to [your own addresses](reachability.md#only-your-own-addresses).

**Agents that connect to other machines.**
- A [reach check](monitoring.md#check-reach) makes agents open connections inside your network, so a manager in the wrong hands must not become a port scanner there. The limits are in the agent, not in the manager: private addresses only, never itself, nothing sent, at most 256 connections in nine minutes, and the answer is only open or not. `"reach": false` in `agent.json` refuses it. What remains: a manager in the wrong hands can learn which of those ports answer.
- An intruder who watches a machine during a check sees connections to the decoys' addresses. Run it when you change the network, not every hour.

**Outbound connections (7).**
- Only the worker processes (and the `tor` and `tunnel` services) have a route out. On Docker Compose the manager makes no outbound call at all: [decoy replies](llm-replies.md) go to the ai-worker over the internal `ai` network, with a key derived from the manager's secret key, and the ai-worker calls the self-hosted model. Without Compose, that call is the one the manager makes itself. Destination, AI and cloud URLs are checked against private and link-local ranges unless a profile allows them (`allow_private`), and HTTP only when `allow_http` says so; redirects are not followed.
- Decoy replies use only a self-hosted model: what an intruder typed never goes to a hosted provider.
- Intelligence leaves only by pull (feeds) or to a TAXII server you configured.
- Once a day the worker asks GitHub (`api.github.com`), or the mirror set in `updates.url`, for this project's releases and reads only version numbers and dates from the answer. The request carries no version and nothing about the install, but GitHub learns the address of a host that runs this. `updates.check` turns it off ([Updates](backups.md#updates)). The console shows the version to staff only, never in the client portal.

**Secrets at rest.**
- Secrets typed in the console, research cleartexts and connector keys are encrypted with keys derived from `manager.key`; API, feed and sensor tokens are stored as digests.
- Backups hold `manager.key` and are therefore as sensitive as the whole install: they are mode 0600. [Encrypt them](backups.md#encrypt-them) to a key that is not on the host.

**Supply chain (6).**
- Release images and files are signed with keyless cosign by the release workflow, with an SBOM attestation and build provenance. Where cosign is installed, `install.sh` checks the image and installs nothing if the check fails. Without cosign it says `NOT VERIFIED` and goes on; `DF_VERIFY=1` makes it stop instead ([Verify](install.md#verify-a-release)).
- CI runs govulncheck on the five agent binaries, gosec, pip-audit, npm audit, Trivy on the tree's configuration, and fuzzes every decoy parser; the release refuses an image with a fixable critical vulnerability (Trivy). OpenSSF Scorecard runs weekly.
- The agents' checksums are signed offline, with a key no workflow has. Whoever takes over the repository or its workflows can publish a release, but no agent installs it. An image is not protected by that key: its signature is the workflow's.
- Actions are pinned by commit; Python and npm dependencies by lock file.

## What is out of scope, or left to you

- **The host.** Root on the manager host is game over: it holds `manager.key` and the database. Patch it, restrict SSH, and keep the Docker socket away from anything else.
- **The network in front of the manager.** TLS for the console is yours unless you use the bundled Caddy or the tunnel; rate limiting of the public paths is coarse (nginx and Caddy defaults).
- **Denial of service** of the public token paths by a determined attacker.
- **Undetectable decoys.** See above.
- **Certainty about who attacks.** The verdict on an AI agent is a help. Whoever has read our source can hide every sign but one, and no alarm depends on it.
- **A malicious MSSP admin.** They can read every client's data by design; the audit log records what they do. A [second admin](approvals.md) stops the worst of it, not the reading.
- **Personal data law.** Research capture keeps user names, passwords and commands for 30 days by default; whether you may is a question for your contracts and your lawyer ([Research capture](research.md)).

## Reporting

See [SECURITY.md](../SECURITY.md): privately through GitHub Security Advisories.
