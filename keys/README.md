# Release keys

## The key agents trust

Agents update themselves only to a release whose checksum list is signed with a key built into them ([docs/agent.md](../docs/agent.md#automatic-updates)). The public keys are in [`agent/internal/update/release.keys`](../agent/internal/update/release.keys); the private one is kept offline by the maintainer. It is not a GitHub secret on purpose: whoever takes over the repository, its workflows or a manager can then still not reach the machines.

What is signed is here: `agent-SHA256SUMS` (the five agents of a release), `agent-VERSION` and `agent-SHA256SUMS.sig`. The builds are reproducible: anyone gets the same bytes from the same source, so the maintainer signs what their own computer built, and the release stops when the image holds anything else.

```sh
scripts/release-key.sh new /media/stick/agents.pem     # once; asks for a passphrase
scripts/release-key.sh sums 0.2.6                      # build and list the agents of the last commit
scripts/release-key.sh sign /media/stick/agents.pem    # sign that list
```

It needs `openssl` 3 and Go or Docker. On Windows, run it with Git's shell: `& "C:\Program Files\Git\bin\bash.exe" scripts/release-key.sh ...`. Keep two copies of the key in different places, and the passphrase apart from both. What to do when it is lost or stolen: [docs/compromise.md](../docs/compromise.md#if-the-release-key-is-lost-or-taken).

To check a release yourself, in its tag: `sh scripts/release-key.sh prove VERSION` builds the agents and compares them with the signed list. The release workflow does the same before it uploads anything.

## The optional key for the manager's files

The release workflow signs the image, the checksum lists and the installer with keyless cosign, and [docs/install.md](../docs/install.md#verify-a-release) shows how to check them. `release.pub` in this folder would be a second, optional signature for `SHA256SUMS`, which `deceptionfield-verify-update DIR --trusted-key keys/release.pub --version X` checks. It is published only when the maintainers commit `release.pub` here and add the matching `DF_RELEASE_ED25519_PEM` secret; until then a release carries no `SHA256SUMS.sig` of its own. Always use the copy from this repository, not one attached to a release: a key delivered next to the files it signs proves nothing.
