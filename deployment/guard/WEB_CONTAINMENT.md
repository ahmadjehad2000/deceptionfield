# Native HTTP and HTTPS on a Linux site guard

`native-http/1` and `native-https/1` run the release wheel's existing HTTP handler on a single authenticated-policy placement. The broker owns the private ingress socket. Each request runs in a fresh, unprivileged, read-only root with new network, PID, mount and IPC namespaces. The handler receives one already connected UNIX stream and a bounded observation pipe. TLS handshakes run inside the child using a dedicated decoy key. Manager credentials, integration credentials, the operating-policy signer and the site queue stay outside the pack root.

The reference supports GET, HEAD, synthetic static content, and the native expiring isolated credential check over HTTPS. Stateful repeat assets and delegated rendering are refused. The worker cannot create IPv4, IPv6 or named UNIX sockets, bind, listen, connect, or transfer descriptors. Python's asyncio selector uses an anonymous UNIX socketpair for local wakeups. systemd kills a frozen broker. Signed expiry applies while disconnected. Site and slot stop markers, lost control inputs, a failed integrity check or an unavailable isolation witness withdraw the port and terminate active connections. Post-commit queue entries survive those stops. A request can terminate before it emits a durable observation.

## Prepare one private slot

1. Use Debian 13 amd64, cgroup v2, systemd, util-linux, libseccomp2 and a trusted root-owned supervisor Python with cryptography. For queue delivery the supervisor also needs the verified Deceptionfield wheel and its runtime dependencies. Verify the release signature against the independent release public key before selecting the wheel digest.
2. Run `bash prepare_web_root.sh EXACT_WHEEL EXPECTED_WHEEL_SHA256` with the required authorized local administrative access. It downloads packages against Debian's signed repository metadata into a fresh private directory and returns a root path. It installs the native handler, contracts and required modules from that wheel. Preserve the resolved package hashes in its parent directory. Move the prepared runtime to a dedicated, root-owned storage path during commissioning. Keep that path unavailable for writes by service users. The runtime does not need package downloads during operation.
3. Create one root-owned slot per listener. The service example expects `/var/lib/deceptionfield/sites/records/web` at mode 0700. Use a distinct path and distinct service unit for every additional slot. Example `config.json`:

   ```json
   {"site":"records","sensor":"records-web","listener":"catalog","placement":"reference","address":"127.0.0.1","port":18721,"rootfs":"/var/lib/deceptionfield/pack-roots/records-web","profile":"native-http/1"}
   ```

4. Copy the approved deployment revision's manifest to `ROOT/opt/df/web-manifest.json` as a root-owned regular file at mode 0444. The site, sensor, listener ID, protocol, port and placement ID must match the slot. A static slot manifest contains one listener and one placement. Keep the same authorized revision in the manager. For HTTPS use `native-https/1` and provision the decoy's TLS certificate and its matching private key under `ROOT/run/web-cert.pem` and `ROOT/run/web-key.pem`. Both must be root-owned, readable by isolated UID 65534 and protected from writes by it. Restrict traversal of the root's parent to authorized administrators. Never use a manager, production service or integration key here.
5. Install the authorized issuer public key in the slot. Run `python site_guard.py digest SLOT` to obtain the aggregate digest of the handler projection, adapter, manifest and, for HTTPS, the certificate. The trusted release and the reviewed root contents are prerequisites to authorizing this digest. Obtain a policy signed for this profile, site, sensor, listener, placement, private address, port, deployment revision, generation, validity interval and digest. The signed envelope and byte-prefix are described in the SSH guard instructions. The runtime is checked before binding and during operation.
6. Initialize the slot using `python site_guard.py init SLOT`. Install and review `deceptionfield-web-guard.service` with the actual trusted paths. The broker must be the only ingress owner. Do not also run the ordinary sensor listener against this registration. This adapter uses manual signed operating policy. It does not automatically convert a manager revision into running guarded exposure.
7. Start the unit in the approved private network and confirm the preflight and listening receipts in the slot's SQLite audit table. Commission from an approved client. Check the returned reference or challenge, the observed peer, exact UUID at the manager, finding, and downstream alert independently. A socket-listening receipt alone cannot certify that path.

## Observations and client responses

For native GET, HEAD and synthetic credential requests, the isolated worker stages the bounded HTTP application response. The broker validates the event and commits it to the local SQLite spool with FULL synchronous durability. Only then does it acknowledge the worker through a private pipe and allow the application response to be sent. An unavailable commit withdraws the guard and closes the connection. TLS negotiation precedes a request. A 405 for an unsupported method carries no lure content or observation. The signed adapter digest changes with this protocol: install the matching broker and worker together while stopped, then issue a fresh signed policy generation before restarting.

An observation records the selected action. A disconnect or guard stop after local commit can prevent the peer from receiving the response. The receipt cannot establish that a client read the body. Pending writes run outside the containment-monitoring loop. A stalled host, unhealthy controls or a failed storage check can still trip the independent systemd watchdog. Its deadline remains two seconds.

## Stop, replay and verify

Create `SLOT/STOP` to withdraw a placement, or `SLOT/../STOP` for all participating site guards. Keep the files in place while investigating. Existing connections close and pending SQLite rows remain available for the trusted drain. An expired policy cannot reactivate a stopped slot. On a fresh boot the issuer must authorize a new generation. Recover expired sensor identity through approved enrollment without changing TLS verification.

After connectivity returns, run `python site_guard.py drain SLOT --manager-config /protected/sensor.toml`. It checks the enrolled identity and requires an exact ordered acknowledgement of the batch before deleting locally. Matching UUID retries are deduplicated by the manager. The qualification used loopback HTTP for this last step. Networked collectors require verified HTTPS. These adapters report the immediate transport peer; a shared address does not identify an individual.

From the source distribution, run the following exercise on a disposable, privileged Debian lab. The outer transient unit uses only loopback, and each decoy child remains more restricted. The output includes the actual wheel digest and the SHA-256 of the Debian package manifest.

```sh
systemd-run --quiet --pipe --wait --collect -p PrivateNetwork=yes \
  -p MemoryMax=512M -p TasksMax=96 -p CPUQuota=100% --working-directory "$PWD" \
  "$TRUSTED_PYTHON" qualification/web_containment_202.py "$DISPOSABLE_ROOT" "$RESULTS/behavior.json" \
  --wheel "$VERIFIED_WHEEL" --replay-dir "$FRESH_PRIVATE_CAPTURE"
```

For replay, prepare a fresh empty PostgreSQL database named `df202_web_guard` on loopback, scoped manager configuration with `isolated_qualification=true`, and one NDJSON archive destination. Use `DJANGO_SETTINGS_MODULE=deceptionfield.settings` and `DECEPTIONFIELD_CONFIG` pointing to that manager configuration. Grant the isolated test process write access to its copied SQLite databases and directories while keeping each `config.json` root-owned and readable. With the installed wheel, run `python qualification/web_containment_202.py replay PRIVATE_CAPTURE RESULTS/replay.json`. The test checks a real manager acknowledgement, deliberately interrupts local completion, retries, and reconciles all four UUIDs and both findings.

This reference covers a single signed static placement per slot, a dedicated root, intact local storage and a functioning host kernel/systemd. Site ingress approval, supported multi-host topology, production certificate/key operations, capacity, sustained disconnection, and the previously deployed general-purpose native sensor require separate qualification.
