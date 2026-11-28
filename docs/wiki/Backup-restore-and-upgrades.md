# Backup, restore and upgrades

## Build one recoverable set

Give the backup an owner, configuration revision, release digest, capture time and independent security-checkpoint sequence. Fence writes for a coordinated snapshot, or use a database-native backup method with a tested consistency boundary. Preserve these parts together:

| Capture | Recovery dependency |
|---|---|
| PostgreSQL database, schema, roles/grants and required WAL | Authorization, observations, cases, delivery state, revocations and collector cursors |
| Evidence objects and NDJSON archives | Exact historical bytes, file integrity and archive delivery reconciliation |
| Sensor spool, guard slot database, signed policy and retained SMB raw archive where applicable | Pending observations, current generation and local stop state |
| Configuration, CA certificates, connector bindings and separately protected key backups | TLS, sensor identity, signed policy, decryption and receiver authentication |
| Current external checkpoint sequence, signature, digest and public verification key | Detect reinstated access, stale security decisions or already-attempted actions after restore |

Encrypt the backup and restrict restore access. Store key material separately from the encrypted payload. Verify a logical PostgreSQL backup on an isolated database. A filesystem copy of a running database directory by itself does not establish a recoverable checkpoint.

## Gate a restore before promotion

Use a trusted manager environment. While the source is quiesced, capture the security register. Sign the exact output bytes with the externally managed Ed25519 signing key. Retain the latest sequence and digest in a separate trusted system. A current checkpoint must include intervening security decisions; an old signed checkpoint can be authentic and still be stale.

```sh
python -m deceptionfield.restore_gate --config manager.toml capture --sequence 42 --output security-42.json
```

Restore into isolated infrastructure. Fence listeners, managers, workers and external destinations until an authorized operator has reconciled all newer revocations, removed memberships, retired references, session state and external actions. Run the verifier against the recovered database using a verification configuration. Obtain `LATEST_DIGEST`, `SEQUENCE` and the signature through the independently trusted recovery process.

```sh
python -m deceptionfield.restore_gate --config recovered.toml verify \
  --checkpoint security-42.json --signature security-42.sig --public-key release-security-checkpoint.pub \
  --latest-sha256 "$LATEST_DIGEST" --latest-sequence "$SEQUENCE" --max-age-seconds "$APPROVED_AGE"
```

On a **hold** result, keep the restored system fenced and resolve the specific mismatch. Compare observation counts, file digests, retained holds, delivery IDs, cursors and remote acknowledgements. NDJSON recovery on a new volume may require an independently pinned archive checkpoint and `adopt-restored-archive`; do not manufacture a successful prior delivery by resetting its cursor. Measure time and missing data before declaring the installation recovered.

## Upgrade or reverse safely

In rc.3, the retention command returns a receipt ID and the count of deleted observations on execution. The restore check fingerprints the remaining observation rows as well as the receipt ledger. An older backup that revives removed evidence fails the new check. When upgrading, quiesce writers, reconcile the source using the prior signed checkpoint, then migrate, sign and independently pin a new checkpoint from that source. See the [retention and recovery procedure](https://github.com/ahmadjehad2000/deceptionfield/blob/main/docs/OPERATIONS.md).

The rc.1 and rc.2 downloads both identify their Python package as `2.0.2`. Record the approved tag and SHA-256 digest of `SHA256SUMS` in your change record. Use a separate environment for the new wheel, since an installer can consider the existing version already satisfied. With the rc.2 verifier installed in a trusted tools environment, verify the unpacked download before installing it:

```sh
deceptionfield-verify-update ./release --trusted-key /path/to/approved-release.pub \
  --version 2.0.2 --manifest-sha256 "$APPROVED_MANIFEST_SHA256"
```

For the first use, verify `SHA256SUMS.sig` with the previously trusted public key and compare the manifest digest with your approval record. The rc.2 migration adds Microsoft placement and collection tables and renames the existing fleet minute index. Retain the previous environment and a recoverable database checkpoint during rehearsal.

1. Record current package, schema, database, sensor, pack and integration versions. Verify the new distribution and its release manifest with the separately trusted public key. Prepare a known-good recoverable set.
2. Rehearse on an isolated, access-controlled clone of the current database. Use a new Python environment. Run `deceptionfield --config manager.toml migrate`, then `check`. The packaged migration command handles supported predecessor namespaces and PostgreSQL checks. If it rejects the predecessor, retain the failure and seek a supported transition. Avoid hand-renaming tables or faking migration history.
3. Reconcile case ownership, audit records, holds, credential revocations and pending deliveries. Dedicated shift functionality was removed in 2.0.2. A rollback target must still meet the secure version floor and preserve that removal.
4. With writers fenced, upgrade the intended manager and workers, verify TLS and identity, then resume a small sensor group. Check a real synthetic observation and external receipt before expanding. Guarded profiles require the exact signed adapter and pack digest; issue a new generation when they change.
5. If a compatible, permitted older application cannot safely use the current schema and trust state, keep the service fenced and use a forward repair. Record the failure and recovery decision before enabling writers.

Use a verified logical backup and restore for a supported glibc-to-musl PostgreSQL transition. An unmarked legacy volume is rejected by the reference image. Disaster recovery across physical hosts and recovery objectives require a tested deployment-specific topology. [Operational notes](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/docs/OPERATIONS.md)
