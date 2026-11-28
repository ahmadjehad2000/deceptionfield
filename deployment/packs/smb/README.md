# Records archive SMB pack 1

**Objective.** Observe authenticated interaction with a restricted synthetic records share. The supported reference profile is Samba and smbclient 4.22.11 on Debian 13 amd64, forced SMB 3.1.1 encryption, loopback TCP 1445, one local account and one read-only file. The service name is FILES-ARCHIVE, the workgroup is RECORDS and the share name is records. The site engineer owns the service. A restricted placement identifies the document owner.

**Runtime boundary.** The qualification launcher runs an extracted package tree inside a separate network, PID and mount namespace. The server chroot has no manager configuration or host filesystem bind. Mounts for run state and logs are size-limited tmpfs. The process receives a restricted capability set, no-new-privileges, read-only package and document mounts, 512 MiB address-space limit, 25 seconds CPU and 256 file descriptors. Samba limits child processes to eight and share connections to four. The only network device is loopback. The client and server use the same isolated namespace. This qualifies protocol semantics and one contained local flow. The separate Linux commissioning guard below enforces cgroup limits and withdraws running flows. Private single-source ingress is documented below.

**Install and commission.** On disposable Debian 13 amd64 infrastructure, provision a signed distribution package root using `bash qualification/protocol_package_root.sh smb`. It prints the new root and leaves a dependency hash inventory alongside it. Verify the candidate release and the pack SHA256SUMS before activation. This profile has no embedded credentials. The launcher generates independent random local test credentials and stores them only inside its private runtime tmpfs. Run from the checkout or extracted source artifact:

```sh
python3 qualification/smb_pack.py /tmp/df202-smb.EXAMPLE/root \
  --sensor smb-qa --revision 20201 --listener archive --placement register \
  --capture /approved-evidence/smb-capture.json
```

Use the actual authorized revision, sensor, listener and placement values. The input asset is `records-register.txt`. The receipt contains a bounded normalized projection. Never add local users, mount a directory, join a domain or configure a production password in the shared host environment for this procedure. Observe the report for the server and client versions, encrypted share listing, exact file digest and denied write. The credential directory and raw logs expire when the namespace exits. Approved operators retain the normalized receipt separately. Recommission on pack or certificate/identity policy change.

**Manager binding.** Apply a site/sensor manifest with one listener using protocol `smb`, port `1445`, and one restricted placement with path `/records-register`. Set the deployment owner and declare the matching synthetic asset. This external listener is handled by Samba. The manager’s native sensor never binds a socket for this protocol. Older sensor contracts receive no SMB intent. Native listening readiness remains unknown until independent external evidence is available.

The supervisor normalizer accepts only a sealed pair of UTC logs from this pack, a distinct segment UUID, and an explicit revision/placement binding. Repeat normalization of the same sealed pair using the same segment UUID. Source acceptance is limited to 512 KiB per file, 8 KiB lines and 100 canonical observations per commissioning segment. Reject oversized segments and preserve them for controlled review. Raw filenames, usernames, password material and arbitrary audit text are excluded. The trusted supervisor must retain the normalized capture durably before disposing of its temporary namespace.

```sh
python3 deployment/packs/smb/normalize.py /protected/sealed-segment /approved-evidence/smb-capture.json \
  --segment SEGMENT-UUID --sensor SENSOR --revision REVISION --listener LISTENER --placement PLACEMENT
python -m deceptionfield.protocol_receipt --config /protected/sensor.toml /approved-evidence/smb-capture.json
```

The forwarder first verifies the enrolled sensor identity, uses the configured CA and the regular authenticated manager ingestion operation, then checks exact accepted UUIDs. Preserve the original file through outage and retry. An HTTP 409 requires investigation of conflicting observation data. Keep manager credentials exclusively on the trusted supervisor outside Samba. The private guard uses a pinned, signed commissioning policy. Long-running continuous log rotation, remote key distribution and authoritative manager retirement receipts remain open.

**Interpretation.** Authentication success/failure, share connection, directory open and reads of the named synthetic file have separate meanings. The client confirms enumeration. A directory-open event alone does not identify how an actor discovered the share. A read creates the local `smb-reference-read` finding. Review source, placement owner and authorized commissioning activity before disposition. Peer identity and actor intent remain unknown. No credential material is captured.

**Stop and cleanup.** The namespace exits after testing. Its processes and writable mounts terminate together. Retain the external normalized evidence per policy. Retire the manager placement through the normal deployment workflow. Use a new isolated namespace for upgrade or reversal and keep old receipt/revision associations. Review the printed disposable root and its package inventory before a separate cleanup of that exact test root.

The pack uses Samba's documented full-audit VFS and authentication audit categories. [Samba VFS full audit](https://www.samba.org/samba/docs/current/man-html/vfs_full_audit.8.html) · [Samba configuration](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)

## Guarded local commissioning

On Debian 13 amd64 the guarded profile runs Samba on TCP 1445 at `10.254.202.2`, using an encrypted SMB 3.1.1 session from `10.254.202.1`. Both addresses exist only inside dedicated Linux network namespaces. One veth links the namespaces. The unit needs systemd with cgroup v2, nftables and connection tracking, iproute2, util-linux with Linux loop devices, e2fsprogs, OpenSSL, and Python 3.13. Place the private slot on an approved encrypted local ext4 or XFS filesystem. A memory-backed or network-mounted slot fails preflight. The qualification used Samba 4.22.11. The local mode supports a commissioning engineer entering the private peer namespace. The private site mode below accepts an authorized client over a separately provisioned private network. Multi-hour disconnected exposure and collection during abrupt host power loss remain unqualified.

1. Verify the release and its pack checksums. Install the pack files as root under `/opt/deceptionfield/smb`. Provision a separate trusted Debian package root under `/var/lib/deceptionfield/smb-root` with the package-root procedure above. Copy the pack's exact `smb.conf` to the root's `etc/samba/smb.conf` and its document to `shares/records/records-register.txt`. Protect the root and all its parents from writes by other users. Keep site, manager and integration secrets outside this tree.
2. Install `deceptionfield-smb-guard@.service` under `/etc/systemd/system/` and reload systemd. Create an operator-owned directory under `/var/lib/deceptionfield/smb/` per commissioning slot, mode 0700. Provision its site-specific Ed25519 public key as `issuer.pem`. Keep the private signing key off the commissioning host. Slot ownership and a separate signing key establish the tenant/site boundary.
3. Place the signed policy bytes in `policy.json` and the detached 64-byte Ed25519 signature in `policy.sig`, both owned by root. Sign the exact bytes with `openssl pkeyutl -sign -rawin -inkey ISSUER-PRIVATE-KEY -in policy.json -out policy.sig` on the authorized issuer. Set the fields shown below. Set `issued` and `expires` to UTC Unix seconds. The signed validity interval can be up to seven days. Existing policies without an issue time may continue for up to one hour. Use a new positive generation for every start. Each successful authorization consumes that generation even if startup later fails.

```json
{
  "profile": "deceptionfield/smb-guard/1",
  "slot": "records-lab",
  "generation": 1,
  "issued": 0,
  "expires": 0,
  "spool": {"raw_mib": 32, "database_mib": 32, "max_pending": 8192},
  "sensor": "records-lab",
  "revision": 202,
  "listener": "archive",
  "placement": "register",
  "pack_sha256": "replace-with-sha256-of-the-verified-pack-SHA256SUMS"
}
```

4. Start `systemctl start deceptionfield-smb-guard@records-lab`. Inspect the unit status, `runtime.json` and the protected `client.auth` in the slot. The guard creates a fresh synthetic local Samba password at each activation. For this local profile an operator with a separately installed trusted smbclient can run the following commands as root.

```sh
unit=deceptionfield-smb-guard@records-lab
slot=/var/lib/deceptionfield/smb/records-lab
pid=$(systemctl show -p MainPID --value "$unit")
nsenter -t "$pid" -n smbclient -p 1445 --use-kerberos=off --client-protection=encrypt \
  -A "$slot/client.auth" //10.254.202.2/records -c ls
```

5. Create `STOP` in the slot to terminate that pack or in its parent to stop every active local SMB slot. The guard also withdraws on signed-input changes, expiry (including a boot-clock deadline), cgroup failure or an unexpected network or nftables configuration. On normal withdrawal it destroys live server TCP sockets, tears down the sole veth and terminates the Samba PID namespace. Each end of the veth has a separate default-deny IPv4/IPv6 firewall. Only the authorized peer may initiate the fixed SMB service. The peer independently rejects Samba-initiated traffic even when the primary server table disappears. systemd kills the unit cgroup if guard heartbeats cease.
6. Inspect `stop.json` for orderly withdrawal or the independent systemd unit result on watchdog failure. Inspect the pending count and delivery status using the spool commands below. On a watchdog stop remove any residual synthetic `client.auth` after the service has stopped. Preserve the slot and its raw image. Clear the relevant stop marker and authorize a higher signed generation only after repairing the cause and recovering pending source tails.

To exercise the complete private profile from a checkout or extracted source artifact, run the following as root on a disposable system. It copies the existing marked Debian package root and creates its own temporary issuer, slots and transient services. No public ports are opened.

```sh
python3 qualification/smb_containment_202.py /tmp/df202-smb.EXAMPLE/root /approved-evidence/smb-guard.json
```

## Private site ingress

For a client on an approved private site network, install `deceptionfield-smb-ingress@.service` and provision a dedicated network namespace named `deceptionfield-ingress-SLOT` with its own locally assigned interface/address. The unit uses the matching namespace under `/run/netns/`. An operator must provision and verify its private route, firewall and administrator-approved source. The launcher rejects the host's initial network namespace. Both the bind address and single permitted source must be literal RFC 1918 IPv4 addresses, and the signed port must be between 1024 and 65535. This is a one-source, bounded SMB commissioning profile.

Add the following field to the same signed policy **before signing it**, using the actual assigned site values. Use the matching private ingress unit instead of the local guard unit for this slot.

```json
"ingress": {"address": "10.33.89.1", "port": 21445, "source": "10.33.89.2"}
```

Start `systemctl start deceptionfield-smb-ingress@records-lab` on the commissioning host. Supply the per-activation synthetic account material to the approved test client over an authorized private channel. From the permitted client, connect directly as an ordinary user:

```sh
smbclient -p 21445 --use-kerberos=off --client-protection=encrypt \
  -A ./private-commissioning.auth //10.33.89.1/records -c ls
```

The trusted guard binds the signed address in the operator's namespace, moves into a new private namespace, verifies both kernel packet filters and Samba readiness, then listens on the retained socket. The relay checks the kernel-reported peer address before opening a connection to the fixed internal Samba endpoint. An unapproved address may complete a TCP handshake and is disconnected before reaching Samba. SMB encryption operates between client and Samba through the byte relay. One live session, a four-connection backlog, 32 KiB transfer chunks, five minutes per session, and the configured database quota bound its resource use. The recent ingress JSON retains the latest 64 accepted sessions. The protected SQLite database keeps their durable history within the slot quota. The same supervisor, stop policy and independent systemd watchdog own the listener and existing sessions.

`ingress-SEGMENT-UUID.json` retains the approved socket's actual source and port, time and shared capture segment. Samba sees only the inner veth peer `10.254.202.1`. Preserve both records. Use the transport peer for network context, and avoid attributing the internally recorded Samba source to a person or augmenting individual events without additional evidence. Unexpected disconnection or watchdog death can leave a start timestamp without an end timestamp. Customer routing, address translation, Windows interoperability and sustained capacity need environmental commissioning.

## Durable collection, sizing and recovery

The guarded profile stores Samba's raw logs on a separate, fixed-size ext4 image, mounted synchronously in the guard's private mount namespace. Only the active segment's log directory is visible inside the Samba jail. The backing file, transport-session receipts, SQLite database and enrolled sensor credential stay on the trusted side. The raw image can include attacker-supplied text and account names. Limit raw access and protect the filesystem with the site's approved at-rest encryption and separate key management. The qualifier used guest ext4 storage. Site encryption and hypervisor durability require independent verification.

The guard preallocates the raw file exclusively in its protected slot. It formats a newly created staging file, verifies the backing allocation at activation and reserves it again after an orderly teardown. A loop device can reclaim zeroed backing extents while mounted. The guard checks free host space for those extents, the database and its rollback journal, and fails closed if that headroom disappears. The normalized spool uses SQLite with full synchronous commits. Each record's stable ID derives from the segment UUID, audit stream and exact byte offset. Event insertion and cursor movement commit in one transaction. A restart continues from the committed position. The bounded parser defers incomplete live lines and stops on unreadable, truncated or replaced streams. Shutdown preserves unread raw bytes, and recovery completes unsealed segments before a new generation can expose Samba.

Size the signed `spool` for the intended traffic, including authentication and share events. Without an explicit sizing object, raw and database budgets are 32 MiB each and the pending limit is 8,192 events. The accepted bounds are 16–8,192 MiB raw, 4–4,096 MiB database and 1–2,000,000 pending events. Provision room for the raw file, up to two database budgets for the database and rollback journal, plus filesystem and diagnostic headroom. Values stay fixed for an existing slot. For an outage lasting 72 hours, multiply the measured aggregate observations per second and observed raw bytes per second by 259,200, allow for burst traffic and retained history, and size all three limits. For example, 0.1 observations per second yields 25,920 pending observations before burst margin. A signed seven-day interval permits such an outage when the actual capacity and containment stay healthy. A real 72-hour endurance run is a separate qualification. Size repeated successful and denied interactions as well as reads. Each activation retains raw segments; include all retained history in the raw budget.

The raw file remains capped even if a compromised Samba fills its writable log area. Falling below 5% raw free space or 1 MiB (whichever is greater), reaching the pending limit, losing the database budget or failing a parser/guard check withdraws the service, including established sessions. Raw retention is independent of delivery. Draining normalized records frees their queue slots but keeps the raw history and protected transport-session receipts for the site's retention/hold policy. Long-running collection can therefore require a new sized slot after authorized archival. A full disk or raw producer failure can leave a gap before a complete source record reaches retained storage. Treat a saturation stop as degraded coverage.

On the supervisor, use root with the installed Deceptionfield Python environment. Keep the approved sensor TOML and credentials outside Samba. `status` requires no network. `drain` uses the existing enrolled protocol receipt path, verifies the manager CA for networked collectors and requires the exact ordered IDs from the authenticated manager. The wire capture is at most 25 observations per request. Local completion follows manager acceptance. After a crash or uncertain acknowledgement retry the same command. A rejection preserves the batch and records its status. Correct identity, authorization or conflicting evidence before retrying.

```sh
slot=/var/lib/deceptionfield/smb/records-lab
python -I /opt/deceptionfield/smb/spool.py status "$slot"
python -I /opt/deceptionfield/smb/spool.py drain "$slot" --config /protected/records-sensor.toml
python -I /opt/deceptionfield/smb/spool.py recover "$slot"
python -I /opt/deceptionfield/smb/spool.py drain "$slot" --config /protected/records-sensor.toml
```

`recover` requires a stopped slot. It locks the slot and mounts its retained raw archive only in a private mount namespace. If a large source tail fills the queue again, alternate drain and recovery until `pending` and `unsealed_segments` both reach zero. If the database or raw image is physically full, preserve the complete slot and consult site storage/retention operations before reactivation. Do not delete the database, copy an old generation record over a newer one, or truncate the raw image to restore exposure. The root-owned operator command can be scheduled locally using the site's approved sensor credential and egress policy.

Back up the complete stopped slot including the database, raw image, generation, policy, public key, recent ingress receipts and operational journal. Store the enrolled sensor credential separately. Legacy guard snapshots named `capture-*.json` keep their original stable IDs. Drain previously retained snapshots with `deceptionfield.protocol_receipt` before upgrading, then sign the new pack digest and a fresh higher generation. The standalone commissioning normalizer remains limited to 100 events per supplied sealed segment. The guard's durable spool processes multiple wire batches.


The extended acceptance harness can exercise real rejection, termination between remote commit and local completion, deduplication, and recovery from a full queue using a disposable PostgreSQL server. Set `DF_QUAL_PG_BIN`, `DF_QUAL_PG_USER`, `DF_QUAL_MANAGER_PYTHON` and `DF_QUAL_MANAGER_WHEEL` to approved local qualification inputs. The non-root PostgreSQL OS user and prepared server must already exist. Use these arguments with the command above:

```sh
python3 qualification/smb_containment_202.py /tmp/df202-smb.EXAMPLE/root /approved-evidence/smb-full.json \
  --replay-hook qualification/smb_spool_pg_202.sh
```

The replay adapter starts PostgreSQL and an installed manager in a new loopback-only network namespace. It compares the installed manager files with the supplied wheel before testing the real protocol. All temporary identities and databases belong to that fixture.
