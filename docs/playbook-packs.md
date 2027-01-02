# Playbook packs

A playbook pack is a checklist for one kind of incident, with safe automation. Fifteen packs, version 1.0, ship
with Deceptionfield, one per use case: ransomware, Active Directory lateral movement, password spraying, name
poisoning, leaked keys, Kubernetes, web applications, AI agents, insiders, malware, decoy tampering, decoy
documents, internet scanning noise, and campaigns across an MSSP's clients.

Packs are off until the MSSP admin turns them on (**Playbooks** in the console, or the
[API](api.md)), for the whole organization or for one client. A client's own setting wins over the
organization's, so a pack can be on for everyone but one client, or on for one client only. Once on, a pack
applies to every incident that matches it, from then on:

- its **steps** appear in a Playbook panel on the incident page, as a checklist anyone who acts on the incident
  can tick. Each tick is audited;
- its **actions** run once on the incident, in the worker, a few seconds after the finding is stored.

The built-in rule playbooks (what happened, how bad it is, what to do) stay on every incident whether or not a
pack applies.

## The packs

| Pack | Use case | Applies to | Steps | Actions |
|---|---|---|---|---|
| **Ransomware early warning** (`ransomware-early-warning`) | Ransomware | rules `decoy-drift`, `restricted-file-opened`; techniques T1486, T1490; high and above | 6 | `raise-severity` to critical, `notify`, `psa-ticket`, `tag` |
| **Credential theft and password spraying** (`credential-theft-and-spray`) | Identity | rules `decoy-credential-tried`, `password-spray-detected`, `honey-identity-signin`; techniques T1110, T1110.003, T1110.004; medium and above | 6 | `notify`, `tag` |
| **Active Directory lateral movement** (`ad-lateral-movement`) | Lateral movement | rules `decoy-lateral-movement`, `breadcrumb-followed`, `kerberoast-lure`, `decoy-host-contacted`; techniques T1021.002, T1550.002, T1558.003; medium and above | 6 | `notify`, `psa-ticket`, `tag` |
| **Name poisoning on the LAN** (`name-poisoning`) | Lateral movement | rules `name-poisoning-detected`; techniques T1557.001; medium and above | 5 | `notify`, `psa-ticket`, `tag` |
| **Cloud or API key leaked** (`cloud-key-leak`) | Cloud | rules `cloud-key-used`, `ai-honey-key-used`; techniques T1552.001, T1078.004; high and above | 5 | `raise-severity` to critical, `notify`, `psa-ticket`, `tag` |
| **Kubernetes intrusion** (`kubernetes-intrusion`) | Kubernetes | rules `kube-api-probed`, `k8s-honey-credential-used`; techniques T1613, T1552.007, T1078.004; medium and above | 4 | `notify`, `tag` |
| **Web application attack** (`web-app-attack`) | Web | rules `web-decoy-route-hit`, `web-honey-cookie-tampered`, `web-honey-field-filled`, `restricted-retrieval`, `expired-reference`; techniques T1190, T1595.003; low and above | 4 | `tag`, `add-note` |
| **Attack by an AI agent** (`ai-driven-attack`) | AI | incidents that are [very likely an AI agent's](ai-attackers.md); high and above | 6 | `notify`, `psa-ticket`, `tag` |
| **AI agent misuse** (`ai-agent-misuse`) | AI | rules `ai-tool-enumerated`, `ai-decoy-tool-called`, `ai-canary-followed`, `ai-agent-card-read`, `ai-agent-task-sent`; techniques T1059; low and above | 4 | `notify`, `tag` |
| **Insider data access** (`insider-data-access`) | Insider | rules `restricted-file-opened`, `restricted-retrieval`, `doc-token-opened`; medium and above | 4 | `notify`, `tag`, `add-note` |
| **Malware delivery** (`malware-delivery`) | Malware | rules `payload-retrieved`, `decoy-exploit-attempt`; techniques T1105, T1190, T1210; high and above | 4 | `notify`, `tag` |
| **Decoy tampering** (`decoy-tampering`) | Integrity | rules `decoy-drift`; techniques T1565.001, T1070.004; medium and above | 3 | `notify`, `psa-ticket` |
| **Decoy document or token opened** (`document-token-opened`) | Documents | rules `doc-token-opened`, `canary-token-triggered`, `email-token-received`; low and above | 4 | `notify`, `tag` |
| **Exposed service scanning (noise)** (`exposed-service-scanning`) | Noise | rules `decoy-service-data`; techniques T1046, T1595; low and above | 2 | `tag`, `suppress-repeats` (12 h), `auto-acknowledge` |
| **Campaign across clients** (`mssp-cross-client-campaign`) | MSSP | a source seen at two or more clients in a week; low and above | 4 | `tag`, `notify`, `add-note` |

A pack's technique matches its sub-techniques too: a pack naming T1110 applies to a finding of T1110.003. A
[custom detection](detections.md) can name a pack with `playbook: <pack id>`; the pack then applies to every
incident with that detection's findings (if the pack is on for the client).

## Actions

Actions never touch a client's systems: no firewall, Active Directory or EDR change. They work only on the
incident and through the existing notice and ticket pipeline.

| Action | What it does |
|---|---|
| `raise-severity` | Raises the incident to the given severity, never lowers it, and queues the `raised` notice. |
| `notify` | Queues the incident's `opened` notice to the destination chosen for the pack (its `notify` setting), whatever that destination's filters say. Skipped when none is chosen. |
| `webhook` | The same, to a webhook destination (the `webhook` setting): signed and retried by the delivery pipeline like any notice. |
| `psa-ticket` | Queues the `opened` notice to every PSA destination (ConnectWise, Autotask, HaloPSA) that reaches the client, which opens a ticket. |
| `tag` | Tags the incident. Tags show on the incident page. |
| `add-note` | Adds the pack's note to the incident's Playbook panel. |
| `auto-acknowledge` | Acknowledges the incident, only when it is open and low. A pack with this action must apply to low incidents only (`min_severity: low`); the check runs again on each incident. The move names the pack as its actor. |
| `suppress-repeats` | Holds the incident's `raised` and `reopened` notices for the given hours: new findings from the source still join it, quietly. Never for an incident that is high or critical by then: news of a break-in is always sent. |

Each action runs at most once per incident. What it did is written beside the checklist with its outcome:
`done`, `skipped` (with why: already that severity, no destination chosen, not low), `failed` (the chosen
destination does not exist or cannot carry this client), or `limited`. Each pack has an hourly limit of actions
per client (`limit_per_hour`, 20 unless the pack says otherwise); past it, actions are written as `limited`
and not done.

### Dry run

Turned on in dry run, a pack writes what it would have done (outcome `would`) and does nothing. Turning dry run
off later runs the actions for real on incidents that match from then on. Use dry run for a week on a new
pack to see how often it would act.

## Who can do what

| | MSSP admin | MSSP analyst | Client and site roles |
|---|---|---|---|
| See the packs and where they are on | Yes | Yes | No (404) |
| Turn packs on and off, choose destinations, dry run | Yes | No (403) | No |
| See an incident's Playbook panel | Yes | Yes | Readers of the incident |
| Tick steps | Yes | Yes | Acting roles on the incident's site |

Changes are audited as `pack-enabled`, `pack-disabled`, `pack-follows-org`, `pack-step-checked` and
`pack-step-unchecked`.

## Writing packs

The packs are YAML files in `deceptionfield/data/packs/`, validated by `deceptionfield check` and `migrate`
(which an upgrade runs) and by the test suite. A pack names `id`, `version: "1.0"`, `title`, `use_case`, `summary`, `applies_to` (`rules`,
`detections`, `techniques`, `cross_client`, `min_severity`), `steps` (`text`, `who`: analyst, engineer, client
or mssp-admin, and `evidence` hints) and `actions`. Packs you add there survive only until the next upgrade;
send useful ones upstream.
