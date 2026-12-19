# Security policy

## Reporting a vulnerability

Report privately through GitHub Security Advisories: open the repository's Security tab and choose "Report a vulnerability". Do not open a public issue for a vulnerability.

Include the version, what you found, steps to reproduce, and the impact you see. We will acknowledge the report, work with you on a fix, and credit you when it ships unless you prefer not to be named.

## Supported versions

| Version | Supported |
|---|---|
| Latest 0.2.x release | Yes |
| Earlier releases | No. Upgrade to the latest 0.2.x release. |

## Verifying releases

The release workflow signs the image, the checksum lists and the installer with keyless cosign; the certificate names this repository's release workflow and the tag. [docs/install.md](docs/install.md#verify-the-image) shows the commands for the image and for the release files. A release may also carry an Ed25519 signature; it is checked against `keys/release.pub` from the git repository once that file is there.
