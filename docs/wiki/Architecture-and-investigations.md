# Architecture and investigations

| Boundary | Owns | What its evidence establishes |
|---|---|---|
| Site sensor | Per-sensor credential, deployment revision and local spool | A particular sensor reported an interaction at its recorded time |
| Guarded decoy | A synthetic placement and bounded protocol behavior | The selected protocol action occurred within that profile |
| Manager / PostgreSQL | Site authorization, observations, findings, case history and delivery work | A committed observation has a stable ID; the rule explains why a finding exists |
| Integration worker | Destination-specific credentials and retriable delivery | Destination acceptance, exact query visibility and a downstream alert are separate results |
| Analyst | Case ownership, judgment and next action | A documented decision with its supporting evidence |

The authenticated sensor supplies the site scope. The transport peer, observed time and received time have distinct meanings. A callback can come from a document preview, proxy or test. A shared IP does not identify a person.

## Choose the placement

- **HTTP or HTTPS document.** Use a restricted synthetic reference. Record the placement owner, validity and distribution. GET, HEAD, challenge and isolated credential use are distinct actions. The private guarded profile runs a single signed static placement per slot. [Native web guard](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deployment/guard/WEB_CONTAINMENT.md)
- **SSH.** Use the bounded records session for reviewed commands and synthetic file reads. Banner-only sensing and an isolated interactive session provide different evidence. [SSH guard](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deployment/guard/README.md)
- **SMB.** The Samba pack supports its documented private share, credentials, listing and read-only synthetic file. Commission with an actual client. Keep domain credentials and real files out of the pack. [SMB pack](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deployment/packs/smb/README.md)

## Investigate and record a decision

1. Open **Investigations → Cases** and select a finding in the relevant site. Note the case reference, placement owner and receiving team.
2. Under **Evidence**, open the source observation. Read its UUID, action, outcome, observed and ingested times, site, sensor, listener and revision. Check exercise or exception context before drawing conclusions.
3. Return to the case and inspect **Related activity** and **Delivery evidence**. Record an external alert ID only after verifying the exact observation and rule at the receiver.
4. Choose **Accept for triage → Record next action**. For an unexplained restricted read, ask the placement owner whether the access was expected. Use **Transfer case** to hand ownership to another team. When closing, record the outcome; apply an evidence hold before the retention window expires where required.

See the real synthetic SMB case on desktop and mobile in the [illustrated walkthrough](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/docs/START_HERE.md).
