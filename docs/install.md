# Install

## Requirements

- Linux with Docker Engine and the Docker Compose v2 plugin.
- curl, and permission to use the Docker daemon.
- Free local ports 19720 (manager) and 19721 (sensor), or others you choose.

## Install from a checkout

No 2.0 release or image has been published yet. Until one is, build the image from the source and let the installer use it:

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield.git
cd deceptionfield
docker build -t deceptionfield:dev .
DF_IMAGE=deceptionfield DF_VERSION=dev ./install.sh
```

Run from a checkout, the installer copies the Compose files from `deploy/` and downloads nothing. Everything below about what the installer does, its options and the optional services applies unchanged.

## One-line install

This applies once a release is published.

```sh
curl -fsSL https://github.com/deceptionfield/deceptionfield/releases/download/v2.0.0-alpha.0/install.sh | sh
```

## Read the installer first

The URL names the release tag. It does not use `releases/latest`, which GitHub does not point at pre-releases.

`install.sh` is served from the tagged GitHub release. It is not covered by `SHA256SUMS`, so the signed-release check below does not apply to it. If you would rather not pipe it to a shell, download it, read it, then run it:

```sh
curl -fsSL -o install.sh https://github.com/deceptionfield/deceptionfield/releases/download/v2.0.0-alpha.0/install.sh
less install.sh
sh install.sh
```

The script is short. It checks Docker, downloads the Compose files for the same tag, creates `~/deceptionfield`, pulls the image, creates the configuration and secrets, starts the stack, waits for the manager and prints a setup code.

## What it does

1. Creates `$DF_HOME` (default `~/deceptionfield`) with `.env`, `compose.yaml`, `manager/` (config and secrets), `sensor/` and `out/`.
2. Runs `init --first-run`, then `setup --first-run`, which migrates the database and creates a first site and a sensor from a sample workspace. It creates no user and no password file.
3. Starts PostgreSQL, manager, worker, sensor and an nginx ingress, bound to `127.0.0.1` only.
4. Writes `$DF_HOME/.installed` last. Running the installer again never changes a finished install, and resumes an unfinished one.

When it finishes it prints a one-time setup code:

```
Open http://127.0.0.1:19720/app/setup and enter this setup code: <code>
```

Open that address and create the first administrator with the code. The code is valid for 24 hours and works once. Running the installer again on a finished install never prints a code; it prints the command that issues a new one (until an administrator exists):

```sh
docker compose --project-directory "$HOME/deceptionfield" -f "$HOME/deceptionfield/compose.yaml" run --rm manager --config /config/manager.toml setup-code
```

To check the sensor, open `http://127.0.0.1:19721/build-inventory`. The sample workspace places a decoy there, and the request appears as an observation in the console.

## Options

Set these environment variables before running the installer.

| Variable | Default | Meaning |
|---|---|---|
| `DF_VERSION` | the release's version | Image tag and release to install. |
| `DF_IMAGE` | `ghcr.io/deceptionfield/deceptionfield` | Image repository. |
| `DF_HOME` | `$HOME/deceptionfield` | Install directory. |
| `DF_MANAGER_PORT` | `19720` | Host port for the manager. |
| `DF_SENSOR_PORT` | `19721` | Host port for the sensor. |
| `DF_REF` | `v$DF_VERSION` | Git ref the Compose files are downloaded from. |
| `COMPOSE_PROJECT_NAME` | `deceptionfield` | Compose project name, saved in `.env` and used for the containers and the database volume. |

The result is saved in `$DF_HOME/.env`. Edit it and run `docker compose up -d` in that directory to apply a change.

To expose the manager beyond the host, put your own TLS reverse proxy in front of it and set `secure_cookies = true` and `hosts` in `manager/manager.toml` ([configuration](configuration.md)).

## Files and permissions

Everything under the install directory that holds secrets or configuration (`manager/`, `sensor/`, `out/`) belongs to the container user (uid 10001): directories are mode 0700 and files 0600. Your own user cannot read or edit them directly. Use `sudo`, or a one-off root container as in the examples below. The examples below assume:

```sh
DF_HOME=$HOME/deceptionfield
IMAGE=ghcr.io/deceptionfield/deceptionfield:2.0.0-alpha.0
```

Edit `manager/manager.toml` (the sensor config is `sensor/sensor.toml`, edited the same way). With `sudo`:

```sh
sudo "${EDITOR:-vi}" "$DF_HOME/manager/manager.toml"
```

Without `sudo`, copy the file out through a root container, edit the copy, and put it back with the right owner and mode:

```sh
docker run --rm --user 0 --entrypoint cat -v "$DF_HOME/manager:/m:ro" "$IMAGE" /m/manager.toml > manager.toml
"${EDITOR:-vi}" manager.toml
docker run --rm -i --user 0 --entrypoint sh -v "$DF_HOME/manager:/m" "$IMAGE" \
  -c 'cat > /m/manager.toml && chown 10001:10001 /m/manager.toml && chmod 600 /m/manager.toml' < manager.toml
rm manager.toml
```

Then restart what reads the file: `docker compose --project-directory "$DF_HOME" restart manager worker` (and `sensor` after a sensor change).

Take a backup of the state directories with a root container, which writes a tarball you own:

```sh
docker run --rm --user 0 --entrypoint sh -v "$DF_HOME:/data:ro" -v "$PWD:/backup" "$IMAGE" \
  -c 'umask 077 && tar -czf /backup/service-state.tar.gz -C /data manager sensor out && chown "$1" /backup/service-state.tar.gz' _ "$(id -u):$(id -g)"
```

See [configuration](configuration.md#backup) for the database dump that goes with it.

## Optional components

- SSH decoy: `docker compose --profile ssh up -d cowrie`, then set `cowrie_host` and `cowrie_port` in the sensor config.
- TAXII export: `docker compose --profile intelligence up -d intel-worker`.
- AI summaries: `docker compose --profile ai up -d ai-worker`, after adding a provider to the [manager config](configuration.md#ai-providers). See [AI](ai.md).
- Cloud connectors: `docker compose --profile cloud up -d cloud-worker`, once the manager config has a `[cloud.NAME]` block; see [Cloud tripwires](cloud-tripwires.md).

## Verify a release

Each release has a wheel, a source archive, `sbom.cdx.json`, `SHA256SUMS` and `SHA256SUMS.sig`, an Ed25519 signature over the checksums. Verify with the public key `keys/release.pub` from the git repository, not only the copy attached to the release. A key attached to the release proves nothing if the release itself was tampered with.

```sh
git clone https://github.com/deceptionfield/deceptionfield
deceptionfield-verify-update DIR --trusted-key deceptionfield/keys/release.pub --version X
```

`DIR` is the directory holding the downloaded release files and `X` is the package version, for example `2.0.0a0`. The command checks the signature, then every file against `SHA256SUMS`, without installing anything. The container image is published to GHCR for linux/amd64 and linux/arm64; its SBOM is attached to the release.

## Verify the image

The image is signed with keyless cosign by the release workflow. Check the signature and that it came from this repository's `release.yml` on a release tag:

```sh
cosign verify ghcr.io/deceptionfield/deceptionfield:2.0.0-alpha.0 \
  --certificate-identity-regexp '^https://github.com/deceptionfield/deceptionfield/.github/workflows/release.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Remove

```sh
cd ~/deceptionfield && docker compose down -v
```

`-v` deletes the database volume. Omit it to keep your data.

To delete the install directory as well, including the `.installed` marker (which is what stops the installer from running again), remove it as root, because its files belong to uid 10001:

```sh
sudo rm -rf ~/deceptionfield
# or, without sudo
docker run --rm --user 0 --entrypoint sh -v "$HOME/deceptionfield:/d" ghcr.io/deceptionfield/deceptionfield:2.0.0-alpha.0 -c 'rm -rf /d/* /d/.[!.]*'
rmdir ~/deceptionfield
```
