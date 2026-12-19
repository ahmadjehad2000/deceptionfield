# Release verification key

`release.pub` is the Ed25519 public key (SubjectPublicKeyInfo PEM) that verifies every deceptionfield release. The maintainers add it to this directory before the first release is tagged, and the release workflow refuses to publish unless it matches the signing secret. Until then this directory holds only this note.

Always use the copy from this repository, not the copy attached to a release: a key delivered next to the files it signs proves nothing if the release was tampered with.

## Verify a release

Download the release files (wheel, source archive, `sbom.cdx.json`, `SHA256SUMS`, `SHA256SUMS.sig`) into one directory, then:

```sh
git clone https://github.com/deceptionfield/deceptionfield
deceptionfield-verify-update DIR --trusted-key deceptionfield/keys/release.pub --version X
```

`X` is the package version, for example `2.0.0a0`. The command checks the signature, then every file against `SHA256SUMS`, and installs nothing.

Generate the file from the private key with `python scripts/sign_release.py public-key PRIVATE.pem --out keys/release.pub`; the release workflow compares the key derived from the `DF_RELEASE_ED25519_PEM` secret byte for byte with this file.

The key's fingerprint is published in the README once the first signed release is cut.
