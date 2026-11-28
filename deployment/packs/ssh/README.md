# Records archive SSH pack 1

This external service provides a public-key-only SSH 2 session for the synthetic records account. An authenticated client starts in `/archive`, can list the `records` directory, enter it, read the synthetic register and exit. The service maps a fixed command vocabulary to in-memory responses. OS shell execution, SCP/SFTP, exec commands, environment changes, PTYs, forwarding and file upload have no handler. The existing Cowrie `ssh` profile retains its separate connection-only behavior.

## Service profile

The qualified server uses Debian 13 amd64 and distribution Paramiko 3.5.1-3; the real client uses OpenSSH. The qualification supervisor builds a read-only chroot from signed Debian packages in a new PID, mount and network namespace, with loopback as its only interface. The daemon runs as UID 65534 with no supplementary groups, no-new-privileges, bounded file descriptors/processes, CPU and address space. Runtime keys live on a private 1 MiB tmpfs. Client private keys and the sensor credential remain outside the server chroot. The server permits one channel, 16 command lines of at most 128 bytes, a 15-second command window and a 25-second connection limit. Issuing a new session resets the working directory.

The site engineer owns the server host key, synthetic authorized public key and restricted register placement. Use new dedicated credentials in a commissioning namespace. Preserve a stable host key for the lifetime of an actual approved deployment. Pin its public fingerprint on the client and retire the synthetic credential and host identity with the service. The qualification creates fresh synthetic keys on each invocation and removes them during teardown. The pack stores no plaintext passwords or private client keys in source or telemetry.

## Commission and reconcile

Verify the signed candidate and the pack file digest. On disposable Debian 13 amd64, run `bash qualification/protocol_package_root.sh ssh` and retain the emitted package root and sibling package checksums. An approved site revision declares protocol `ssh-shell`, port `2222`, one restricted placement at logical path `/records-register` and its synthetic asset. Record the site, revision, listener ID, placement and owner. Native sensor contract 5 reports this service as externally supervised and never binds the listener. Earlier contracts receive no external-service intent.

```sh
python3 qualification/ssh_pack.py /tmp/df202-ssh.EXAMPLE/root --sensor SENSOR --revision REVISION --listener LISTENER --placement PLACEMENT --capture /approved-evidence/ssh-capture.json
python -m deceptionfield.protocol_receipt --config /protected/sensor.toml /approved-evidence/ssh-capture.json
```

The first command uses real OpenSSH with a pinned host key, tests a denied synthetic key, opens a shell, exercises state transitions, retrieves one fixture, tests an unavailable command and checks that a second shell starts in its initial directory. The trusted supervisor persists allowed events with stable event IDs, placement, revision, UTC time and a per-connection lineage. The second command requires the matching enrolled sensor identity and an exact manager receipt. Keep the capture until successfully acknowledged and retain it per site evidence policy.

The `ssh-reference-read` finding links the synthetic file read to its observed session. An unknown public-key offer records a refused key without recording account/key input or implying a successful signed login. A confirmed SSH session records the authenticated synthetic account interaction without storing the private key or submitted command text. Investigate commissioning and legitimate synthetic-account use with the placement owner. The peer identifies a transport endpoint.

## Operational boundary

The native command module consumes no OS shell text and supports only the declared responses. The tested reference has no external reachability. Runtime exit destroys the namespace and temporary keys. Preserve the normalized receipt independently. Recommission after a version or key change. Continuous remote supervision, external health/kill signals, production reachability still requires site-specific qualification. The distro package inventory must be included in vulnerability review. For the server interface and signature verification contract see [Paramiko ServerInterface](https://docs.paramiko.org/en/3.5/api/server.html).

For continuous private exposure via a signed policy and an externally owned TCP listener, use the [Linux site guard](../../guard/README.md). Its private OpenSSH run, cgroup bounds, six active-session withdrawals and retained manager replay are documented independently of the commissioning-only loopback runner.
