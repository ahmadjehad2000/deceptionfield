# Release verification key

Releases are signed without a key held by anyone: the release workflow signs the image, the checksum lists and the installer with keyless cosign, and [docs/install.md](../docs/install.md#verify-a-release) shows how to check them. Nothing in this directory is needed for that.

This directory is for a second, optional signature. `release.pub` is an Ed25519 public key (SubjectPublicKeyInfo PEM) for `SHA256SUMS.sig`, which `deceptionfield-verify-update` checks. It is published only when the maintainers commit `release.pub` here and add the matching `DF_RELEASE_ED25519_PEM` secret; the release workflow then refuses to publish unless the two match. Until then this directory holds only this note, and a release carries no `SHA256SUMS.sig`.

Always use the copy from this repository, not the copy attached to a release: a key delivered next to the files it signs proves nothing if the release was tampered with.

## Verify a release with the key

Download the release files (wheel, source archive, `sbom.cdx.json`, `SHA256SUMS`, `SHA256SUMS.sig`) into one directory, then:

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield
deceptionfield-verify-update DIR --trusted-key deceptionfield/keys/release.pub --version X
```

`X` is the package version, for example `0.2.4rc1`. The command checks the signature, then every file against `SHA256SUMS`, and installs nothing.

Generate the file from the private key with `python scripts/sign_release.py public-key PRIVATE.pem --out keys/release.pub`; the release workflow compares the key derived from the `DF_RELEASE_ED25519_PEM` secret byte for byte with this file.

The key's fingerprint is published in the README once a release is signed with it.
