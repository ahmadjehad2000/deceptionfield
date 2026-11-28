# Security policy

## Report a vulnerability privately

Use **Security → Report a vulnerability** on the official repository when GitHub private vulnerability reporting is available. [Open the private reporting form](https://github.com/ahmadjehad2000/deceptionfield/security/advisories/new)

If the private form is unavailable, ask a repository maintainer for a private reporting channel. A public issue can request contact without including vulnerability details. Keep customer observations, decoy contents, tokens, infrastructure identifiers and details that would expose a live deployment out of public issues and pull requests.

Include the affected Deceptionfield version, artifact SHA-256, deployment profile, role or trust boundary, observed impact and a minimal synthetic example. Include a redacted error or evidence pointer if it helps establish scope. Maintainers can use this information to reproduce the issue in isolation, assess affected profiles and coordinate a fix and disclosure. This project publishes no guaranteed response interval or external security certification.

## Operator responsibilities

- Verify release checksums and signatures against a public key obtained through a separately trusted channel. Record the artifact digest when commissioning a site or reporting an issue.
- Keep manager, database, integration and signing credentials outside decoy filesystems. Protect spools, evidence archives, backups and secret files with site-approved controls. Require verified TLS across network trust boundaries.
- Treat a decoy as potentially compromised. Use the documented guarded profile and local stop, scoped identities and an explicit inbound exposure policy. Sensor signatures and timestamps describe a source; they cannot vouch for its truth after compromise.
- After a suspected credential compromise, withdraw the affected exposure, preserve its audit and delivery state, revoke the affected identity and arrange approved re-enrollment. During recovery, admit only a current, independently verified security checkpoint before resuming writers.

[Emergency stop and incident diagnostics](docs/wiki/Emergency-stop-and-troubleshooting.md) · [Recovery procedures](docs/wiki/Backup-restore-and-upgrades.md) · [Release boundaries](docs/OPERATIONS.md)
