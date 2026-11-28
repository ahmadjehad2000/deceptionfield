# Two-guest failover qualification

The signed public Deceptionfield 2.0.2 wheel and release-matched manager/database images ran in two separate Debian KVM kernels on one physical host. PostgreSQL used synchronous remote apply. A synthetic webhook receiver committed an event, then deliberately withheld its acknowledgement. The controller disconnected the primary guest’s TAP, verified the standby remained read-only and confirmed primary power fencing before promoting the standby.

The replacement guest manager accepted the original event again **4.531 seconds** after the partition. Its worker recovered the outstanding unmodified 45-second lease and reconciled the receipt at **45.801 seconds**. Three synthetic observations produced three findings, three acknowledged jobs and three unique receiver rows. Both sends of the uncertain event carried the same ID and body digest. Manager ingress, WAL replication and webhook delivery used TLS 1.3. The transient systemd unit exited cleanly with no processes remaining in its cgroup. [Sanitized receipt](guests.json)

## Reproduce with the exact inputs

Use a disposable root-administered Linux host with KVM, systemd, QEMU, local Docker Engine, iproute2, OpenSSL, Debian package metadata, cpio, xz, patch and e2fsprogs. Keep its test images and package cache intact. The guest harness refuses a host network and prepares separate ext4 disks. No ports are published on the host.

| Input | Exact value |
|---|---|
| Signed wheel SHA-256 | `55aa91222bf9f9819de8a990d4be54b4e76dc798b49734b6e87853da79600338` |
| Signed source archive SHA-256 | `23fd378151745d0f681f388ed9dfcb93042ed05dfacdb517565f43bb3c2eb615` |
| Manager image identifier | `sha256:6f7ee3c9573cb47d4ae63b09028aa364f424e16f80251a339b8c7d8f5230a3b9` |
| PostgreSQL image identifier | `sha256:8b6b33a56854f2cd374c2ceec8b9b9c65d70529b54797ced5488102ea4ee65f6` |
| Guest kernel | `linux-image-6.12.117+deb13-cloud-amd64_6.12.117-1_amd64.deb` |
| Controller Python | Python 3.12 environment with the exact public wheel and locked dependencies already installed |
| Guest applications | Python 3.12.16, UID 10001, PostgreSQL 16.16 |

Provide the signed release directory, the cached kernel package and the absolute path to the installed controller Python. The script verifies the independently pinned signing-key fingerprint, manifest signature, package hashes and local Docker IDs. The manager image must carry the reference tag `df202-img-manager:df202-img-1795881140-1167931`. These are local content IDs; a tag alone is insufficient.

```sh
sudo bash reproduce.sh /absolute/path/to/signed-bundle \
  /absolute/path/to/linux-image-6.12.117+deb13-cloud-amd64_6.12.117-1_amd64.deb \
  /absolute/path/to/installed-runtime/bin/python
```

The [binding patch](public-image-bindings.patch) applies to the four HA harness files extracted from the signed source archive. It changes the test manager image tag and exact digest and the corresponding command shown in the receipt. PostgreSQL is supplied through the harness’s existing image argument. All behavioral assertions run as shipped. The receipt records pre-patch and post-patch SHA-256s.

Only export the sanitized result. The root-private working directory also contains temporary database passwords, signing material, CA private keys and guest disks. A local fence-and-promote trial cannot establish physical-host or site recovery, automatic quorum, a replacement standby, or a sustained RTO/RPO.
