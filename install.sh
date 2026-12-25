#!/bin/sh
# deceptionfield installer: published image + Docker Compose. See deploy/compose.yaml.
set -eu

# The GitHub repository that publishes deceptionfield: its deploy files, its image and the image's signature.
REPO=ahmadjehad2000/deceptionfield
PUBLISHED_IMAGE=ghcr.io/$REPO
DF_VERSION=${DF_VERSION:-0.2.5-hotfix}
DF_IMAGE=${DF_IMAGE:-$PUBLISHED_IMAGE}
DF_HOME=${DF_HOME:-$HOME/deceptionfield}
case $DF_HOME in /*) ;; *) DF_HOME=$PWD/$DF_HOME ;; esac  # Commands below run from inside it.
DF_MANAGER_PORT=${DF_MANAGER_PORT:-19720}
DF_SENSOR_PORT=${DF_SENSOR_PORT:-19721}
DF_REF=${DF_REF:-v$DF_VERSION}
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-deceptionfield}
export COMPOSE_PROJECT_NAME
case $DF_HOME in /*) ;; *) DF_HOME=$PWD/$DF_HOME ;; esac
IMAGE=$DF_IMAGE:$DF_VERSION
# Where the Compose files come from when this script is not run from a checkout (a mirror can replace it).
DF_DEPLOY_URL=${DF_DEPLOY_URL:-https://raw.githubusercontent.com/$REPO/$DF_REF/deploy}
# Signature check of the published image: auto (check when cosign is installed), 1 (refuse to install without
# the check) or 0 (never check). DF_COSIGN names the cosign program.
DF_VERIFY=${DF_VERIFY:-auto}
DF_COSIGN=${DF_COSIGN:-cosign}
# Payload fetching: 1 (the default) runs the fetch worker and its Tor client (compose profile fetch) and turns
# [fetch] on; 0 leaves both off. See docs/payload-fetching.md.
DF_FETCH=${DF_FETCH:-1}
case $DF_FETCH in 0|1) ;; *) echo "deceptionfield: DF_FETCH must be 0 or 1" >&2; exit 1 ;; esac
# DF_PROFILE=research adds the SSH decoy (Cowrie, compose profile ssh) and a sample plan that relays SSH to it,
# for a honeypot that records whole sessions. DF_CAPTURE=standard makes every decoy keep no cleartext passwords
# or sessions (docs/research.md). DF_DEMO=1 fills the new install with two demo clients (deceptionfield demo).
DF_PROFILE=${DF_PROFILE:-default}
case $DF_PROFILE in default|research) ;; *) echo "deceptionfield: DF_PROFILE must be default or research" >&2; exit 1 ;; esac
DF_CAPTURE=${DF_CAPTURE:-research}
case $DF_CAPTURE in research|standard) ;; *) echo "deceptionfield: DF_CAPTURE must be research or standard" >&2; exit 1 ;; esac
DF_DEMO=${DF_DEMO:-0}
case $DF_DEMO in 0|1) ;; *) echo "deceptionfield: DF_DEMO must be 0 or 1" >&2; exit 1 ;; esac
# Reachability (docs/reachability.md). DF_PUBLIC_HOST=df.example.com runs Caddy on ports 80 and 443 with automatic
# HTTPS for that name, serving token paths and agent sync (DF_PUBLIC_CONSOLE=1 adds the console). DF_TUNNEL=1 with
# DF_TUNNEL_TOKEN uses a Cloudflare named tunnel instead of open ports; DF_PUBLIC_HOST is then the tunnel's hostname.
DF_PUBLIC_HOST=${DF_PUBLIC_HOST:-}
# On a finished install, DF_UPDATE_FILES=1 replaces the deploy files that differ from this release (see compare_files).
DF_UPDATE_FILES=${DF_UPDATE_FILES:-0}
case $DF_UPDATE_FILES in 0|1) ;; *) echo "deceptionfield: DF_UPDATE_FILES must be 0 or 1" >&2; exit 1 ;; esac
DF_PUBLIC_CONSOLE=${DF_PUBLIC_CONSOLE:-0}
DF_TUNNEL=${DF_TUNNEL:-0}
DF_TUNNEL_TOKEN=${DF_TUNNEL_TOKEN:-}
case $DF_PUBLIC_CONSOLE in 0|1) ;; *) echo "deceptionfield: DF_PUBLIC_CONSOLE must be 0 or 1" >&2; exit 1 ;; esac
case $DF_TUNNEL in 0|1) ;; *) echo "deceptionfield: DF_TUNNEL must be 0 or 1" >&2; exit 1 ;; esac
if [ -n "$DF_PUBLIC_HOST" ] && ! printf '%s' "$DF_PUBLIC_HOST" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'; then
  echo "deceptionfield: DF_PUBLIC_HOST must be a DNS name such as df.example.com" >&2; exit 1
fi
if [ "$DF_TUNNEL" -eq 1 ] && { [ -z "$DF_TUNNEL_TOKEN" ] || [ -z "$DF_PUBLIC_HOST" ]; }; then
  echo "deceptionfield: DF_TUNNEL=1 needs DF_TUNNEL_TOKEN (the tunnel's token) and DF_PUBLIC_HOST (its public hostname)" >&2; exit 1
fi
entry=
if [ "$DF_TUNNEL" -eq 1 ]; then entry=tunnel; elif [ -n "$DF_PUBLIC_HOST" ]; then entry=caddy; fi
SIGNER="^https://github\\.com/$REPO/\\.github/workflows/release\\.yml@refs/tags/v"
ISSUER=https://token.actions.githubusercontent.com
FILES="compose.yaml ingress.conf cowrie.cfg cowrie-persona.sh userdb.txt backup.sh caddy/Caddyfile caddy/Caddyfile.console"

die() { echo "deceptionfield: $*" >&2; exit 1; }

port_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" { found = 1 } END { exit !found }'
  elif command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "$1" >/dev/null 2>&1
  else
    return 1
  fi
}

# 1. Preflight
command -v docker >/dev/null 2>&1 || die "Docker is required: install it from https://docs.docker.com/engine/install/ and run this again."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required: install the docker compose plugin and run this again."
docker info >/dev/null 2>&1 || die "Cannot talk to the Docker daemon: start it, or add your user to the docker group."
command -v curl >/dev/null 2>&1 || die "curl is required to check the manager and download files."

# From its folder and with no -f, so your compose.override.yaml, or COMPOSE_FILE in .env, counts here as it does when you
# run docker compose there yourself. A COMPOSE_FILE of the calling shell is some other project's.
compose() { (unset COMPOSE_FILE; cd "$DF_HOME" && docker compose "$@"); }

# The setup code is never printed for an installed home: it may be stale or already used.
setup_code_command() {
  echo "cd \"$DF_HOME\" && docker compose run --rm manager --config /config/manager.toml setup-code"
}

show_ready() {
  echo "  Console: http://127.0.0.1:$DF_MANAGER_PORT/app/"
  echo "  If no administrator exists yet, get a setup code with (it is refused once one exists):"
  echo "    $(setup_code_command)"
  echo "  then open http://127.0.0.1:$DF_MANAGER_PORT/app/setup and enter it."
  # Alpha installs signed in as "operator" with a generated password; say where it is if that file is still there.
  # The directory belongs to uid 10001, so ask a container (a failed probe just means no hint).
  if [ -d "$DF_HOME/manager" ] && docker run --rm --user 0 --entrypoint test -v "$DF_HOME/manager:/m:ro" "$IMAGE" -f /m/operator.pass >/dev/null 2>&1; then
    echo "  An earlier install created a user named operator. Its password file: $DF_HOME/manager/operator.pass"
    echo "  Show the password with: docker run --rm --entrypoint cat -v \"$DF_HOME/manager:/m:ro\" $IMAGE /m/operator.pass"
  fi
}

# The deploy files of this release: from the checkout the script is in, else downloaded.
here=
if [ -f "$0" ] && [ -f "$(dirname "$0")/deploy/compose.yaml" ]; then
  here=$(cd "$(dirname "$0")" && pwd)
fi
# Writes the release's copy of deploy file $1 to a temporary file beside its place and names it in $tmp.
fetch_deploy_file() {
  mkdir -p "$DF_HOME/$(dirname "$1")"
  tmp=$(mktemp "$DF_HOME/$(dirname "$1")/.$(basename "$1").XXXXXX")
  if [ -n "$here" ]; then
    cp "$here/deploy/$1" "$tmp" || { rm -f "$tmp"; return 1; }
  else
    curl -fsSL "$DF_DEPLOY_URL/$1" -o "$tmp" || { rm -f "$tmp"; return 1; }
  fi
  chmod 644 "$tmp"
}

# On a finished install: name each deploy file that is not this release's. It may be your change or an older
# release's file, so it is kept and the new one goes beside it as FILE.new; DF_UPDATE_FILES=1 puts the new one in place
# and keeps yours as FILE.old-DATE.
compare_files() {
  stamp=$(date +%Y%m%d-%H%M%S)
  differ=0
  for f in $FILES; do
    if ! fetch_deploy_file "$f"; then
      echo "  The deploy files were not compared with $DF_VERSION: could not get $f."
      return 0
    fi
    if [ ! -e "$DF_HOME/$f" ]; then
      mv "$tmp" "$DF_HOME/$f"; echo "  $f: new in this release, added."
    elif cmp -s "$tmp" "$DF_HOME/$f"; then
      rm -f "$tmp"
    elif [ "$DF_UPDATE_FILES" = 1 ]; then
      cp -p "$DF_HOME/$f" "$DF_HOME/$f.old-$stamp" || { rm -f "$tmp"; die "Could not keep a copy of $DF_HOME/$f; it was not changed."; }
      mv "$tmp" "$DF_HOME/$f"; echo "  $f: replaced. Yours is kept as $f.old-$stamp"
    else
      mv "$tmp" "$DF_HOME/$f.new"; echo "  $f: differs from $DF_VERSION. The release's is beside it: $f.new"
      differ=1
    fi
  done
  if [ "$differ" -eq 1 ]; then
    echo "  Nothing of yours was changed. Keep your own changes in compose.override.yaml, which no upgrade touches,"
    echo "  then take the release's files with DF_UPDATE_FILES=1 (it keeps a copy of each)."
  fi
}

# 2. Is there an install here? Never touch an existing one.
# .installed is written last, only after setup succeeded and the stack answered.
resume=0
if [ -f "$DF_HOME/.installed" ]; then
  echo "deceptionfield is already installed in $DF_HOME"
  if compose ps --status running --services 2>/dev/null | grep -q '^manager$'; then
    echo "  The stack is running."
  else
    echo "  The stack is not running. Start it with: cd \"$DF_HOME\" && docker compose up -d"
  fi
  compare_files
  show_ready
  exit 0
fi

# 3. The published image is signed by the release workflow of $REPO (keyless cosign). Check that before anything
# is created, when cosign is here; say so plainly when it is not checked.
verify_image() {
  if [ "$DF_IMAGE" != "$PUBLISHED_IMAGE" ]; then
    echo "Using the image $IMAGE. It is not the published image, so there is no signature to check."
    return 0
  fi
  if [ "$DF_VERIFY" = 0 ]; then
    echo "NOT VERIFIED: the signature of $IMAGE was not checked (DF_VERIFY=0)."
    return 0
  fi
  if ! command -v "$DF_COSIGN" >/dev/null 2>&1; then
    [ "$DF_VERIFY" != 1 ] || die "DF_VERIFY=1 but cosign is not installed: install it from https://docs.sigstore.dev/cosign/system_config/installation/ and run this again."
    echo "NOT VERIFIED: cosign is not installed, so the signature of $IMAGE was not checked."
    echo "  To check it, install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run this again,"
    echo "  or verify by hand: https://github.com/$REPO/blob/$DF_REF/docs/install.md#verify-the-image"
    return 0
  fi
  echo "Pulling $IMAGE..."
  docker pull -q "$IMAGE" >/dev/null || die "Could not pull $IMAGE: check the version and your network; nothing was changed."
  # Verify the digest that was pulled, not the tag, so what is checked is what runs.
  digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE" 2>/dev/null | grep "^$DF_IMAGE@sha256:" | head -n 1) || digest=
  [ -n "$digest" ] || die "Could not read the digest of $IMAGE after pulling it; nothing was changed."
  "$DF_COSIGN" verify "$digest" --certificate-identity-regexp "$SIGNER" --certificate-oidc-issuer "$ISSUER" >/dev/null 2>&1 ||
    die "The signature of $digest did NOT verify: it was not signed by the release workflow of $REPO. Nothing was installed."
  echo "Verified: $digest is signed by the release workflow of $REPO."
}
verify_image

init_done=0
if [ -d "$DF_HOME/manager" ]; then
  # manager/ is private to uid 10001, so the host user cannot stat inside it; ask a container.
  # `test` exits 1 for "absent"; anything else means the probe itself failed.
  probe=0
  docker run --rm --user 0 --entrypoint test -v "$DF_HOME:/data:ro" "$IMAGE" -f /data/manager/manager.toml >/dev/null 2>&1 || probe=$?
  case $probe in
    0) init_done=1; resume=1 ;;
    1) ;;
    *) die "Could not check $DF_HOME (docker exited $probe, for example the image $IMAGE could not be pulled): fix Docker and run this again; nothing was changed." ;;
  esac
fi

if [ "$resume" -eq 0 ]; then
  for port in "$DF_MANAGER_PORT" "$DF_SENSOR_PORT"; do
    if port_busy "$port"; then
      name=DF_MANAGER_PORT
      [ "$port" = "$DF_SENSOR_PORT" ] && name=DF_SENSOR_PORT
      die "Port $port is already in use: free it or set $name to another port."
    fi
  done
  if [ "$entry" = caddy ]; then
    for port in 80 443; do
      if port_busy "$port"; then die "Port $port is already in use: Caddy needs ports 80 and 443 for automatic HTTPS (or use DF_TUNNEL=1)."; fi
    done
  fi
else
  echo "Resuming an unfinished install in $DF_HOME"
fi

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ -f "$DF_HOME/compose.yaml" ]; then
    echo "deceptionfield: install did not finish. Look at: cd \"$DF_HOME\" && docker compose logs" >&2
    echo "Run this installer again to resume; it will not redo finished steps." >&2
  fi
}

# 4. Deploy files (kept as they are when resuming)
mkdir -p "$DF_HOME"
trap on_exit EXIT
for f in $FILES; do
  [ "$resume" -eq 1 ] && [ -f "$DF_HOME/$f" ] && continue
  # Moved into place only on success, so a truncated download is never kept (a resume would skip an existing file).
  fetch_deploy_file "$f" || die "Could not get $f from ${here:-$DF_DEPLOY_URL}"
  mv "$tmp" "$DF_HOME/$f"
done
# Cowrie's own host name, kernel and OpenSSH build for this install; an existing one is kept.
sh "$DF_HOME/cowrie-persona.sh" "$DF_HOME/cowrie.env" || die "Could not write $DF_HOME/cowrie.env"
if [ "$resume" -eq 0 ] || [ ! -f "$DF_HOME/.env" ]; then
cat > "$DF_HOME/.env" <<ENV
DF_HOME=$DF_HOME
DF_IMAGE=$DF_IMAGE
DF_VERSION=$DF_VERSION
DF_MANAGER_PORT=$DF_MANAGER_PORT
DF_SENSOR_PORT=$DF_SENSOR_PORT
COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME
ENV
if [ -n "$entry" ]; then
  # The tunnel token is a secret: .env is then readable by its owner only.
  chmod 600 "$DF_HOME/.env"
  {
    echo "DF_ENTRY=$entry"
    echo "DF_PUBLIC_HOST=$DF_PUBLIC_HOST"
    if [ "$entry" = caddy ]; then
      if [ "$DF_PUBLIC_CONSOLE" -eq 1 ]; then echo "DF_CADDYFILE=Caddyfile.console"; fi
    else
      echo "DF_TUNNEL_TOKEN=$DF_TUNNEL_TOKEN"
    fi
  } >> "$DF_HOME/.env"
fi
profiles=
if [ "$DF_FETCH" -eq 1 ]; then profiles=fetch; fi
if [ "$DF_PROFILE" = research ]; then profiles=${profiles:+$profiles,}ssh; fi
if [ "$entry" = caddy ]; then profiles=${profiles:+$profiles,}public; fi
if [ "$entry" = tunnel ]; then profiles=${profiles:+$profiles,}tunnel; fi
if [ -n "$profiles" ]; then echo "COMPOSE_PROFILES=$profiles" >> "$DF_HOME/.env"; fi
fi

# 5. Private files, created as the host user (never repeated once manager.toml exists)
if [ "$init_done" -eq 0 ]; then
  echo "Creating configuration and secrets..."
  flags="--capture $DF_CAPTURE"
  if [ "$DF_FETCH" -eq 1 ]; then flags="$flags --fetch"; fi
  if [ "$DF_PROFILE" = research ]; then flags="$flags --ssh"; fi
  if [ -n "$entry" ]; then flags="$flags --host $DF_PUBLIC_HOST --public-url https://$DF_PUBLIC_HOST"; fi
  if [ "$entry" = caddy ] && [ "$DF_PUBLIC_CONSOLE" -eq 1 ]; then flags="$flags --secure-cookies"; fi
  # shellcheck disable=SC2086 # the flags are words of our own, split on purpose
  docker run --rm --user "$(id -u):$(id -g)" -v "$DF_HOME:/data" "$IMAGE" init /data --first-run $flags
fi

# Hand the private directories to the container user (uid 10001) before anything runs as it.
# backups belongs to the container user too: the manager reads its status; the backup service (root) writes 0600
# archives, which hold the database and the manager's secrets.
mkdir -p "$DF_HOME/samples" "$DF_HOME/enrich" "$DF_HOME/captures" "$DF_HOME/backups"
docker run --rm --user 0 --entrypoint chown -v "$DF_HOME:/data" "$IMAGE" -R 10001:10001 /data/manager /data/sensor /data/out /data/samples /data/enrich /data/captures /data/backups

# 6-7. Database, then migrate and seed (setup is idempotent)
echo "Starting the database..."
compose up -d --wait postgres
echo "Setting up the first site and sensor..."
sample=workspace
if [ "$DF_PROFILE" = research ]; then sample=research; fi
compose run --rm --no-deps -v "$DF_HOME/sensor:/sensor" manager --config /config/manager.toml setup --first-run \
  --sample "/opt/app/examples/$sample.yaml" --sensor-key-out /sensor/sensor.key </dev/null
if [ "$DF_DEMO" -eq 1 ]; then
  echo "Adding the demo clients..."
  compose run --rm --no-deps manager --config /config/manager.toml demo </dev/null || echo "deceptionfield: the demo was not added (see above); the install itself is complete."
fi

# 8. Everything else
echo "Starting deceptionfield..."
compose up -d

# 9. Wait for the login page
url=http://127.0.0.1:$DF_MANAGER_PORT/login/
waited=0
until curl -fsS -o /dev/null "$url" 2>/dev/null; do
  waited=$((waited + 2))
  [ "$waited" -le 120 ] || die "The manager did not answer at $url within 120 s."
  sleep 2
done

# 10. Issue the setup code (a new code replaces any earlier one). It is refused once an administrator exists.
code=$(compose run --rm -T manager --config /config/manager.toml setup-code </dev/null 2>/dev/null | tr -d '\r') || code=
: > "$DF_HOME/.installed"

# 11. Done
echo
echo "deceptionfield $DF_VERSION is ready."
if [ -n "$entry" ]; then
  echo "  Public address: https://$DF_PUBLIC_HOST (tokens and agents). Check it in the console: Settings, Reachability, Run the self-test."
fi
if [ -n "$code" ]; then
  echo "  Open http://127.0.0.1:$DF_MANAGER_PORT/app/setup and enter this setup code: $code"
  echo "  The code is valid for 24 hours. Get a new one with:"
  echo "    $(setup_code_command)"
else
  show_ready
fi
