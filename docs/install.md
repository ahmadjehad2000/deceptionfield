# Install

## Requirements

- Linux with Docker Engine and the Docker Compose v2 plugin.
- curl, and permission to use the Docker daemon.
- Free local ports 19720 (manager) and 19721 (sensor), or others you choose.

## One-line install

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh | sh
```

That is the whole install. The script checks Docker, downloads the Compose file and its companion files from `deploy/` for the same tag, pulls the published image `ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix` (linux/amd64 and linux/arm64), creates the configuration and secrets in `~/deceptionfield`, starts the stack, waits for the manager and prints a setup code. Nothing is built on your machine and no source checkout is needed. The image also carries the agent for Windows, Linux and macOS, so the manager hands out agents to endpoints by itself.

The URL names the release tag, so the script, the Compose files and the image are all the same version.

### The signature check

The image is signed by this repository's release workflow. When [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is installed, the installer pulls the image, checks the signature of the exact digest it pulled, and installs nothing if the check fails:

```
Verified: ghcr.io/ahmadjehad2000/deceptionfield@sha256:... is signed by the release workflow of ahmadjehad2000/deceptionfield.
```

When cosign is not installed, the installer goes on and says so in a line that starts with `NOT VERIFIED`. To refuse an unverified install, set `DF_VERIFY=1`:

```sh
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh | DF_VERIFY=1 sh
```

### Read the installer first

If you would rather not pipe a script to a shell, download it, read it, then run it:

```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh
less install.sh
sh install.sh
```

The script is about 300 lines. The same file is attached to the GitHub release with a cosign bundle, `install.sh.cosign.bundle`; see [Verify a release](#verify-a-release).

## Build from a checkout

To run exactly the source you have read, or a change of your own, build the image and let the installer use it:

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield.git
cd deceptionfield
docker build -t deceptionfield:dev .
DF_IMAGE=deceptionfield DF_VERSION=dev ./install.sh
```

Run from a checkout, the installer copies the Compose files from `deploy/` and downloads nothing. An image you built has no signature, so none is checked, and the installer says so. Everything below about what the installer does, its options and the optional services applies unchanged.

## What it does

1. Creates `$DF_HOME` (default `~/deceptionfield`) with `.env`, `compose.yaml` and the other files of `deploy/`, Cowrie's own identity (`cowrie.env`), `manager/` (config and secrets), `sensor/`, `out/`, and the folders `samples/`, `enrich/`, `captures/` and `backups/`.
2. Runs `init --first-run`, then `setup --first-run`, which migrates the database and creates a first site and a sensor from a sample workspace. It creates no user and no password file.
3. Starts PostgreSQL, the manager, worker, sensor, enrich worker and backup service, and an nginx ingress bound to `127.0.0.1` only; with `DF_FETCH=1` (the default) also the fetch worker and its Tor client, and whatever the options below add.
4. Writes `$DF_HOME/.installed` last. Running the installer again resumes an unfinished install, and on a finished one compares the deploy files with the release ([below](#your-own-changes-and-the-releases-files)).

When it finishes it prints a one-time setup code:

```
Open http://127.0.0.1:19720/app/setup and enter this setup code: <code>
```

Open that address and create the first administrator with the code. The code is valid for 24 hours and works once. Running the installer again on a finished install never prints a code; it prints the command that issues a new one (until an administrator exists):

```sh
cd ~/deceptionfield && docker compose run --rm manager --config /config/manager.toml setup-code
```

To check the sensor, open `http://127.0.0.1:19721/build-inventory`. The sample workspace places a decoy there, and the request appears as an observation in the console.

## Options

Set these environment variables before running the installer.

| Variable | Default | Meaning |
|---|---|---|
| `DF_VERSION` | the release's version | Image tag and release to install. |
| `DF_IMAGE` | `ghcr.io/ahmadjehad2000/deceptionfield` | Image repository. |
| `DF_HOME` | `$HOME/deceptionfield` | Install directory. |
| `DF_MANAGER_PORT` | `19720` | Host port for the manager. |
| `DF_SENSOR_PORT` | `19721` | Host port for the sensor. |
| `DF_REF` | `v$DF_VERSION` | Git ref the Compose files are downloaded from. |
| `DF_DEPLOY_URL` | this repository at `DF_REF` | Where the Compose files are downloaded from; set it to a mirror of `deploy/` on a network that cannot reach GitHub. |
| `DF_VERIFY` | `auto` | Signature check of the published image: `auto` checks when cosign is installed, `1` refuses to install without the check, `0` never checks. |
| `DF_COSIGN` | `cosign` | The cosign program to use. |
| `DF_FETCH` | `1` | `1` runs the fetch worker and its Tor client (compose profile `fetch`) and turns `[fetch]` on; `0` leaves payload fetching off. See [Payload fetching](payload-fetching.md). |
| `DF_PROFILE` | `default` | `research` also runs the SSH decoy (Cowrie, compose profile `ssh`), points the sensor at it and its log, and starts from a sample plan with an SSH listener on port 18722 (host port 19722, loopback). See [Research capture](research.md). |
| `DF_CAPTURE` | `research` | `standard` writes `[capture] default = "standard"`: no decoy keeps cleartext passwords, commands or sessions. Each deployment can still be switched in the console. |
| `DF_DEMO` | `0` | `1` adds two demo clients whose hits raise every rule (`deceptionfield demo`), to look around before deploying. Archive them to put them away. |
| `DF_PUBLIC_HOST` | empty | A DNS name such as `df.example.com`: runs Caddy on ports 80 and 443 with automatic HTTPS for it (compose profile `public`) and sets the public address. See [Reachability](reachability.md). |
| `DF_PUBLIC_CONSOLE` | `0` | With `DF_PUBLIC_HOST`, `1` also serves the console and sign-in pages there and turns on secure cookies. |
| `DF_TUNNEL`, `DF_TUNNEL_TOKEN` | `0` | `1` with a Cloudflare named tunnel's token runs `cloudflared` (compose profile `tunnel`) instead of opening ports; `DF_PUBLIC_HOST` is then the tunnel's public hostname. |
| `COMPOSE_PROJECT_NAME` | `deceptionfield` | Compose project name, saved in `.env` and used for the containers and the database volume. |

The result is saved in `$DF_HOME/.env`. Edit it and run `docker compose up -d` in that directory to apply a change.

To make tokens and agents reach the manager from the internet, install with `DF_PUBLIC_HOST` (Caddy) or `DF_TUNNEL=1` (Cloudflare Tunnel), or put your own TLS proxy in front of it; then run the self-test in **Settings, Reachability**. See [Reachability](reachability.md).

### Your own changes and the release's files

Put your changes (a port, a volume, a proxy, resource limits) in **`compose.override.yaml`** in `$DF_HOME`. Compose merges it by itself, the installer uses it too, and no upgrade touches it. A `COMPOSE_FILE` in `.env` works as well, for more files than one. Run `docker compose` from inside the folder and without `-f`: with `-f compose.yaml` Compose leaves the override out.

To upgrade the deploy files, run the new release's installer again. On a finished install it changes nothing of yours: it adds files the release has and yours has not, names each file that differs, and writes the release's beside it as `FILE.new`.

```
  compose.yaml: differs from 0.2.4. The release's is beside it: compose.yaml.new
```

Compare the two, move what is yours into `compose.override.yaml`, and run it once more with `DF_UPDATE_FILES=1`: each file that differs is replaced, and yours is kept as `FILE.old-DATE`. Then `docker compose up -d --force-recreate`, so that every service reads the new files. All steps of an upgrade are in [Upgrade](backups.md#upgrade).

## Demo data

`DF_DEMO=1` adds two demo clients during the install. On an install that has no clients yet and no observations, add them later with:

```sh
cd ~/deceptionfield
docker compose run --rm manager --config /config/manager.toml demo
```

The demo switches the organization to `mssp` mode and creates "Northwind Dental (demo)" and "Acme Legal LLP (demo)". Each has a site, a decoy plan of protocol decoys, decoy hosts, a poison watch and a decoy file, and canary tokens of most kinds. It adds ten days of hits from documentation and private addresses that raise every rule, through the same paths real hits take. It sends nothing anywhere, because no destination is configured. Archive the two clients to put the demo away. It refuses a database that already holds clients or observations.

## Files and permissions

Everything under the install directory that holds secrets, configuration or captured data (`manager/`, `sensor/`, `out/`, `samples/`, `enrich/`, `captures/`, `backups/`) belongs to the container user (uid 10001): directories are mode 0700 and files 0600. Your own user cannot read or edit them directly. Use `sudo`, or a one-off root container as in the examples below. The examples below assume:

```sh
DF_HOME=$HOME/deceptionfield
IMAGE=ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix
```

Most manager settings are edited in the console, in **Settings** ([Configuration](configuration.md#settings-in-the-console)); only `secret_file` and `[postgres]` need the file. A value you set in the file pins that setting: the console then shows it locked. To edit `manager/manager.toml` (the sensor config is `sensor/sensor.toml`, edited the same way) with `sudo`:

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

The `backup` service already backs up the database and `manager/` every day into `backups/` (also uid 10001; each archive mode 0600): see [Backups](backups.md). For a one-off copy of every state directory, use a root container, which writes a tarball you own:

```sh
docker run --rm --user 0 --entrypoint sh -v "$DF_HOME:/data:ro" -v "$PWD:/backup" "$IMAGE" \
  -c 'umask 077 && tar -czf /backup/service-state.tar.gz -C /data manager sensor out && chown "$1" /backup/service-state.tar.gz' _ "$(id -u):$(id -g)"
```

See [configuration](configuration.md#backup) for the database dump that goes with it.

## Optional components

- SSH decoy: `docker compose --profile ssh up -d cowrie`, then set `cowrie_host`, `cowrie_port` and `cowrie_log` in the sensor config ([Configuration](configuration.md)).
- TAXII export: `docker compose --profile intelligence up -d intel-worker`.
- AI summaries: `docker compose --profile ai up -d ai-worker`, after adding a provider in Settings, AI or the [manager config](configuration.md#ai-providers). See [AI](ai.md).
- Cloud connectors: `docker compose --profile cloud up -d cloud-worker`, once a connector is set in Settings, Cloud connectors or as a `[cloud.NAME]` block; see [Cloud tripwires](cloud-tripwires.md).

## Verify the image

The release workflow signs the image with keyless cosign: there is no key to keep or lose, and the certificate names the workflow and the tag it ran on. This is the check the installer makes:

```sh
cosign verify ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix \
  --certificate-identity-regexp '^https://github\.com/ahmadjehad2000/deceptionfield/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Two more things are attached to the image. A CycloneDX SBOM, as a signed attestation:

```sh
cosign verify-attestation --type cyclonedx ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix \
  --certificate-identity-regexp '^https://github\.com/ahmadjehad2000/deceptionfield/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

And build provenance, which the GitHub CLI checks:

```sh
gh attestation verify oci://ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix --repo ahmadjehad2000/deceptionfield
```

## Verify a release

Each GitHub release has:

- the wheel and the source archive, `sbom.cdx.json`, and `SHA256SUMS`, which lists those three;
- the agent for five platforms (`deceptionfield-agent-windows-amd64.exe`, `-linux-amd64`, `-linux-arm64`, `-darwin-amd64`, `-darwin-arm64`) and `agent-SHA256SUMS`, which lists them. These are the binaries inside the image, so a manager's `/agent/download/SHA256SUMS` shows the same checksums;
- the [web app trap](web-deception.md) packages (`deceptionfield-web-python-X.tar.gz`, `deceptionfield-web-node-X.tgz`, `deceptionfield-web-X.js`) and `sdk-SHA256SUMS`, which lists them;
- `install.sh`;
- a cosign bundle for each of `SHA256SUMS`, `agent-SHA256SUMS`, `sdk-SHA256SUMS` and `install.sh`, named `<file>.cosign.bundle`.

To check an agent binary, download it with `agent-SHA256SUMS` and `agent-SHA256SUMS.cosign.bundle`, then verify the list and the file against it:

```sh
cosign verify-blob agent-SHA256SUMS --bundle agent-SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp '^https://github\.com/ahmadjehad2000/deceptionfield/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c agent-SHA256SUMS
```

`SHA256SUMS`, `sdk-SHA256SUMS` and `install.sh` are checked the same way with their own bundles. `gh attestation verify FILE --repo ahmadjehad2000/deceptionfield` checks the build provenance of the wheel, the source archive or an agent binary.

### The Ed25519 release key

A release may also carry `SHA256SUMS.sig`, an Ed25519 signature made with a key the maintainers hold, and `release.pub`. It is published only once that key exists: `keys/release.pub` in the git repository is the trust root, and until that file is there the cosign bundles above are the signatures to check. When it is there, verify with the copy from the repository, not the copy attached to the release, which proves nothing if the release itself was tampered with:

```sh
git clone https://github.com/ahmadjehad2000/deceptionfield
deceptionfield-verify-update DIR --trusted-key deceptionfield/keys/release.pub --version X
```

`DIR` is the directory holding the downloaded release files and `X` is the package version, for example `0.2.5.post1`. The command checks the signature, then every file against `SHA256SUMS`, without installing anything.

## Remove

```sh
cd ~/deceptionfield && docker compose down -v
```

`-v` deletes the database volume. Omit it to keep your data.

To delete the install directory as well, including the `.installed` marker (which is what stops the installer from running again), remove it as root, because its files belong to uid 10001:

```sh
sudo rm -rf ~/deceptionfield
# or, without sudo
docker run --rm --user 0 --entrypoint sh -v "$HOME/deceptionfield:/d" ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix -c 'rm -rf /d/* /d/.[!.]*'
rmdir ~/deceptionfield
```
