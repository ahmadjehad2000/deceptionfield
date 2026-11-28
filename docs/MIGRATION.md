# Upgrade to Deceptionfield 2.0.2

This release changes the Python distribution, CLI, Django application label and PostgreSQL relation names. It removes the shift report and its navigation. Case assignment, investigation history, audit, holds and delivery records remain independently owned. Operators choose the PostgreSQL database name in their configuration. The migration keeps that database, its data and connection identity in place.

## Prepare an offline upgrade

1. Identify the source installation and verify its release manifest, package checksum and signing key using its existing trust policy. The tested starting points are the signed 2.0.1rc1 wheel and the earlier local 2.0.2 wheel identified in the receipt below.
2. Stop all managers, workers, schedulers, importers and administrative writers attached to the database. Fence them against automatic restart. Preserve sensor spools and pending connector work. The migration acquires exclusive locks on the affected relations with a five-second lock timeout.
3. Take a complete, access-controlled backup. Include PostgreSQL, evidence archives, connector cursors and configuration, trusted keys, retained sensor spools, revocation state and the current external recovery checkpoint. Verify that the backup can be restored offline to an isolated system. Record current case/hold counts, retained usage and an authorized analyst's inherited permission.
4. If recovery admission uses a signed checkpoint, verify that checkpoint **before conversion** with the original verifier, pinned digest, sequence and trusted key. Its signed schema, register names and migration rows describe the source namespace. Preserve the original bytes and signature.
5. Install the verified target wheel into a clean, pinned Python environment. Update the service commands to `deceptionfield` and the application setting to `deceptionfield.settings` wherever the operator supplies it directly. Use `DECEPTIONFIELD_CONFIG` for environment-based configuration. Keep services stopped during migration.

## Apply and verify

```sh
deceptionfield --config /protected/manager.toml migrate
deceptionfield --config /protected/manager.toml check
```

Use the normal CLI for an upgrade. It identifies the predecessor by its migration history, verifies the physical tables, columns, content types and known quota functions, and serializes migration attempts. PostgreSQL renames the existing tables and their dependent catalog objects in one transaction. Stable database OIDs and Django content-type primary keys preserve foreign keys, group permissions and role assignments. The CLI updates the quota trigger function bodies, reconciles retained counts, records the source namespace for historical SQLite imports, and completes outstanding Django migrations. Repeating the command checks the current schema. Fresh installations follow Django's native transaction boundaries, including the historical concurrent index creation.

While still fenced, verify that a previously authorized analyst can open an existing case, see its prior audit and hold, and retain the assigned site scope. Confirm the retired report URL returns 404. Verify retention counts against the saved pre-upgrade totals. Compare representative destination and pending delivery IDs. Take a new canonical checkpoint with the next approved sequence, sign it through the existing independent signing process, pin the new digest externally, and verify it with the canonical recovery gate before enabling services. Never rewrite signed historical labels by hand. Apply the same procedure to archive-specific signed checkpoints whose schema identifiers changed.

The canonical `namespace_upgrade` receipt is part of the upgraded database backup. Existing SQLite import revisions use its recorded source namespace to reproduce historical event UUIDs. Fresh sources record their UUID namespace in the import revision. A missing or conflicting namespace on an existing source requires recovery or reconciliation before reimport.

A mixed namespace, unknown predecessor history, mismatched model shape, competing migration, unexpected function/trigger or quota reconciliation failure blocks the upgrade. Read the CLI reason, keep writers stopped and investigate. The namespace transaction rolls back on failure. Avoid `--fake`, manual migration-label edits and deleting a conflicting relation as a general remedy.

## Reversal and recovery

Before the transaction commits, PostgreSQL restores the original catalog and rows on failure. After success, keep the system fenced if verification fails. Use a compatible, verified forward repair or restore the complete backup into an isolated environment, reconcile newer memberships, revocations, holds, actions, evidence and cursors, and repeat the supported conversion before reopening service. Restoring an old database or starting an old wheel alone can reactivate the removed report or override newer security decisions. Recovery must use a permitted build and freshly verified recovery admission state.

## Qualification

The namespace preview wheel SHA-256 was `1cfae2d40fea58fdac160370cac84c2520635e10744f69f04e4b98cec7da5574`. On PostgreSQL 17.12 and Django 5.2.19, both signed starting wheels preserved row digests and database OIDs for 12 populated model tables. The original group permission and 24 or 36 content-type IDs survived. Real insert, move, delete and truncate operations exercised the four quota triggers. The final 285 index and constraint names and definitions matched a fresh install on both paths. A deliberately mixed table and a later quota mismatch both blocked migration, and the original application reconciled its historical state after rollback. These measurements identify the tested preview. Use the final artifact digest and release acceptance record to determine packaged release status. [Sanitized qualification receipt](qualification/namespace-upgrade.json)

The public harness requires a fresh disposable PostgreSQL database named `dfns_*`, bound to `127.0.0.1` in an isolated network namespace. Run it outside the source checkout using the installed environments and the same private fixture directory for both stages:

```sh
# From the original installed environment, use its original Django settings.
python /path/to/qualification/namespace_upgrade_202.py seed /private/upgrade-fixture
# Install the candidate and set its canonical configuration and Django settings.
deceptionfield --config /private/lab.toml migrate
deceptionfield --config /private/lab.toml migrate
python /path/to/qualification/namespace_upgrade_202.py verify /private/upgrade-fixture
python /path/to/qualification/namespace_upgrade_202.py catalog /private/upgrade-fixture
```

The harness's `mixed`, `unmix`, `corrupt`, `repair` and `original` modes exercise rollback on disposable data only. Initialize the empty database with the original installed CLI before seeding. Compare the catalog fingerprint with a fresh, separately migrated canonical installation. Customer-specific SQL functions, reporting jobs, direct table references, customized schemas and third-party integrations require operator review before cutover.
