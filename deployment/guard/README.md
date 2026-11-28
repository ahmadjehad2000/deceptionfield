# Linux guard for records SSH and native web

For the externally supervised native HTTP and HTTPS profiles, use [Native web containment](WEB_CONTAINMENT.md). Both use the broker, signed policy, systemd watchdog and retained local queue described here.

The reference profile exposes one externally supervised SSH placement on one explicit private IPv4 address. A root-owned broker owns every client TCP socket. Each accepted stream gets a fresh PID, network, mount and IPC namespace and a read-only reduced filesystem. The broker gives an unprivileged pack process one UNIX stream, a bounded event pipe and the observed transport peer. The only interface in the private namespace is loopback. An irrevocable seccomp filter denies creating or connecting sockets, accepting other connections, ancillary descriptor exchange and io_uring creation. This also covers creation of DNS, IPv6, cloud metadata and management connections. Linux root, the broker, kernel, cgroup hierarchy, signed Debian pack root, system clock and issuer are trusted. The dedicated synthetic SSH host key is available to the SSH implementation. Manager and connector credentials belong to separate host configuration.

The systemd service independently requires a watchdog heartbeat and kills a frozen broker and its workers on expiry. The broker polls signed control inputs and health every 200 ms, requires recent checks before forwarding, enforces wall-clock and boot-time expiry, and allows at most eight sessions. Losing an issuer or package integrity check, changing the policy, reaching the pending evidence ceiling, a failed isolation preflight or a local emergency stop prevents continued exposure. Existing external connections are owned solely by the broker. A parent-death signal to unshare terminates its private PID namespace if the broker exits abnormally. A later start records the interrupted broker in the audit log. An operating policy can be used disconnected on the same boot until its signed expiry. Reboot requires a newly signed higher generation. The configured site clock must be trustworthy; ensure its local time source remains available when disconnected.

## Install and authorize one slot

1. Use a dedicated Linux host with cgroup v2, systemd, util-linux unshare, libseccomp2, mount namespaces, x86_64 Debian 13 and the release's verified Python 3.12 runtime including cryptography. Install the guard files in a root-owned directory, with no group/world write access anywhere on that administrative path. The service template expects /opt/deceptionfield/guard and /opt/deceptionfield/runtime. The transient acceptance run used a 512 MiB memory limit, 96 tasks and one CPU of cgroup quota. The broker refuses missing, unlimited or over-budget limits.
2. Prepare a separate root-owned filesystem from signed Debian dependencies for the existing [SSH pack](../packs/ssh/README.md), with Python and Paramiko. Provision its /opt/df/archive_shell.py from the same release and verify the pack SHA256SUMS. The filesystem root, /usr, /opt, /opt/df and /run must be traversable by the isolated UID 65534. Keep synthetic /run/host.key and /run/authorized.pub root-owned, readable by that UID, with no write access to the group or others. For example, use a root:nogroup key at mode 0440. The host-side parent directory of this filesystem must be root-private. The root must contain only this pack and its dedicated material. Do not mount host services, host proc, cgroup controllers, management sockets or configuration inside it.
3. Create a private root-owned slot at /var/lib/deceptionfield/sites/records/ssh, mode 0700, with root-owned ancestor directories. Create config.json with exactly the following fields. Replace the example site, sensor, placement, listener, root and IP with the approved deployment values. Qualify any non-loopback exposure in its actual authorized site. Keep host ingress restricted to the approved client audience.

   ```json
   {"site":"records","sensor":"records-one","placement":"register","listener":"archive","rootfs":"/var/lib/deceptionfield/pack-roots/ssh/root","address":"127.0.0.1","port":2222}
   ```

4. Install this slot's administrator-selected Ed25519 public key as issuer.pem. Keep its private signing key off the sensor. Generate policy.json with the same site, sensor, placement, listener, address and port, no rootfs field, and the following additional fields. Supply positive JSON integers for version, revision, generation and UTC epoch seconds. Set version to 1 and profile to ssh-records/1. The pack_sha256 is the lowercase SHA-256 of the exact installed archive_shell.py. Generation must increase for changed policy. Maximum signed validity is seven days. Use a shorter interval consistent with the site's outage and withdrawal requirements.

   ```text
   version, profile, revision, generation, valid_from, valid_until, pack_sha256
   ```

5. On the approved offline issuer, sign the literal bytes of policy.json prefixed with ASCII deceptionfield/site-guard/1 and one NUL byte. An example OpenSSL invocation follows. Transfer only the resulting policy.json, policy.sig and approved public key to the host. Stop the slot before replacing the files. Start only after both files and their permissions have been verified. A changed signed generation requires an explicit restart and new commissioning.

   ```sh
   (printf 'deceptionfield/site-guard/1\0'; cat policy.json) > policy.message
   openssl pkeyutl -sign -rawin -inkey /issuer/records-private.pem -in policy.message -out policy.sig
   ```

6. Run the installed Python against site_guard.py init SLOT once; repeated initialization refuses to replace existing state. Install and review deceptionfield-records-guard.service, adjusting the verified paths and slot for this deployment. Run the service under systemd with the documented finite budgets. Preserve state.db and the slot lock. The supervisor uses state.db for the latest generation, previous boot and signed policy digest, pending observations and local audit. Deny unattended restoration, removal or replacement of this authority. Confirm allowed and denied login, exact banner/file retrieval, source-to-finding correlation and an independent stop test before recording site coverage.

## Withdrawal, recovery and recording

Create SLOT/STOP to stop one pack or SITE/STOP in its parent to stop every participating guard under that site. The stop survives restart while the file exists. systemctl stop on the reviewed unit also closes current sockets. Preserve the slot database, keys and pending rows. Verify from the approved client that the previous connection terminated and no new connection is possible. Inspect the audit table and service journal. Resolve the failed condition and independently confirm the correct current policy, trust root, revision and stop decision before removing a marker or starting a replacement. A change to the local emergency stop never reauthorizes an expired policy.

At most 8,192 normalized observations remain pending in the FULL-synchronous SQLite store; the database has a 16,384-page limit. Provision it on encrypted, monitored durable storage. A saturated or unhealthy store stops service. Session strings are reduced to the known SSH action/outcome vocabulary. The trusted broker supplies peer, placement, sensor binding, event ID and session lineage. Pack-reported actions retain the trust limits of a compromised decoy. Pre-capture data can be lost when a process is killed. Accepted SQLite rows survive withdrawal. Retain the service journal for startup, budget and storage failures.

Once the approved collector is reachable, run the installed Python against site_guard.py drain SLOT --manager-config /protected/sensor.toml. The host process uses the existing enrolled sensor identity, approved collector routes and normal exact-ID wire readback. The pack never receives this configuration. Unacknowledged rows remain for retry. Site operators must size the spool and configure a recurring drain for the chosen load. The local test verified the captured observations through an actual installed manager and PostgreSQL after inducing a failure between remote acknowledgement and local queue completion. A 72-hour measured outage and a sustained enterprise workload remain unqualified.

## Qualification

In a disposable Debian 13/WSL2 lab, the test used unmodified OpenSSH 10.0p2 and the signed-package Paramiko 3.5.1 root. The client retrieved the synthetic file and repeatedly executed its supported working-directory command while the guard lost health, was killed or frozen, expired or received a site/pack stop. The qualification checked the socket closed, new connections were refused, the worker tree exited and committed rows survived. It also rejected an altered signature, wrong-site policy, older generation and expired restart. The kernel denied IPv4, IPv6 and UNIX socket creation after the privilege drop. The actual broker ran inside an additional loopback-only outer namespace with zero production listeners.

Use the signed release source and a newly created disposable root from qualification/protocol_package_root.sh ssh. The following invocation runs the private acceptance exercise under the same cgroup budgets, using a trusted root-owned candidate runtime. Run the separate qualification.guard_replay_202 Django test in a disposable local PostgreSQL installation using the resulting capture as qualification/fixtures/guard-ssh-events.json. The reference receipts are guard-ssh-private.json and guard-ssh-queue-replay.txt alongside the release evidence.

```sh
systemd-run --quiet --pipe --wait --collect -p PrivateNetwork=yes -p MemoryMax=512M -p TasksMax=96 -p CPUQuota=100% --working-directory "$PWD" -- /opt/deceptionfield/runtime/bin/python qualification/guard_202.py "$DISPOSABLE_ROOT" "$PRIVATE_RESULTS/guard-ssh-private.json" --capture "$PRIVATE_RESULTS/guard-ssh-events.json"
```

The SSH exercise covers the bounded records SSH pack. Native web has a separate acceptance receipt for its isolated handler. Samba requires its own runtime boundary. A full host compromise, kernel failure, full-system guest, network partition between enterprise managers and cross-host disaster recovery are outside this profile's test envelope.
