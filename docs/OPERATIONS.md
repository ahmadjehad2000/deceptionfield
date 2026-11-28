# Installation and operations

The local Linux Compose quickstart generates separate credentials and serves the operator console on loopback. A Python installation requires Python 3.12, PostgreSQL, a private manager configuration and the locked dependencies. The `deceptionfield` executable requires an explicit configuration file. Copy `examples/manager.toml` to a private directory, configure the database created for this installation, and generate fresh private files for the database password and session signing key. Use verified TLS for a networked database and an encrypted volume for its contents.

```sh
deceptionfield --config manager.toml migrate
deceptionfield --config manager.toml check
deceptionfield --config manager.toml manager --bind 127.0.0.1
```

Run the worker separately using `deceptionfield --config manager.toml worker`. Use a verified TLS edge for remote clients and site sensors. Enroll each sensor using its own identity and protect its spool. Provision the independent guard, signed policy and private runtime before enabling a guarded decoy.

## Upgrade and reversal

Starting with rc.3, a successful `retention SITE DAYS --execute` records the site, cutoff, database role and count of deleted observations in the same transaction. A dry run creates no receipt. The role identifies the database session used by the local manager command. Keep your administrative access log to attribute use of a shared database role to a person.

The fenced restore check also fingerprints retained observations, envelopes, provider evidence, Microsoft collection gaps and retention receipts. It streams rows in primary-key order and stores counts and digests in the checkpoint. A selectively restored observation therefore blocks admission even when newer receipts survived. Allow time for a full scan on the recovery copy. Keep services fenced on any timeout or mismatch.

Before upgrading a recovery authority, verify the current backup and its independently pinned checkpoint with the matching prior build. Migrate the reconciled source while writers are stopped, capture a new checkpoint with a higher external sequence, sign it and pin it separately. Rehearse verification of a restored clone with the new binary before resuming writers. An older checkpoint lacks the expanded register set. Approval of a new checkpoint requires the authoritative source or independent reconciliation of subsequent deletions. Signing a suspect restore would hide that discrepancy. External SIEMs, exported archives and backups retain their own deletion policies.

Quiesce the manager, workers and collectors for an application-name migration. Back up PostgreSQL, the evidence store, local spools, integration cursors, security checkpoints and separately held secrets. Exercise the upgrade on a restored copy first. Install in a new environment. Keep the existing database name and point the new configuration at that database. Use the new `DECEPTIONFIELD_CONFIG` name for Django tooling. Operator commands take `--config`.

Preserve signed historical records and original outbound receipts. Use a forward repair above the removed-feature floor. For an existing PostgreSQL installation moving from glibc to musl/Alpine, use a verified logical backup and restore; the reference container rejects an unmarked old data volume. Reconcile later revocations, retired placements and completed actions before resuming restored writers.

## Local release and evidence

Use the signed manifest and a separately trusted Ed25519 public key. Verify the entire release directory before installation.

```sh
deceptionfield-verify-update RELEASE_DIRECTORY --trusted-key TRUSTED_PUBLIC_KEY --version 2.0.2
```

The 72-hour disconnected-duration test was excluded at the operator's request. Short crash, expiry, backlog, denial and replay cases establish only the tested scope. The 60-minute RTO is a maximum service recovery target, not a mandatory one-hour wait. A short recovery exercise on a local hypervisor cannot establish an enterprise disaster objective. Customer-specific Jira and cloud-provider acceptance require independently designated test resources. The signed local review package is a release candidate.

