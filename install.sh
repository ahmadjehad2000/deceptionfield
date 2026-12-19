#!/bin/sh
# deceptionfield installer: published image + Docker Compose. See deploy/compose.yaml.
set -eu

DF_VERSION=${DF_VERSION:-2.0.0-alpha.0}
DF_IMAGE=${DF_IMAGE:-ghcr.io/deceptionfield/deceptionfield}
DF_HOME=${DF_HOME:-$HOME/deceptionfield}
DF_MANAGER_PORT=${DF_MANAGER_PORT:-19720}
DF_SENSOR_PORT=${DF_SENSOR_PORT:-19721}
DF_REF=${DF_REF:-v$DF_VERSION}
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-deceptionfield}
export COMPOSE_PROJECT_NAME
case $DF_HOME in /*) ;; *) DF_HOME=$PWD/$DF_HOME ;; esac
IMAGE=$DF_IMAGE:$DF_VERSION
BASE_URL=https://raw.githubusercontent.com/deceptionfield/deceptionfield/$DF_REF/deploy
FILES="compose.yaml ingress.conf cowrie.cfg userdb.txt"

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

compose() { docker compose --project-directory "$DF_HOME" -f "$DF_HOME/compose.yaml" "$@"; }

# The setup code is never printed for an installed home: it may be stale or already used.
setup_code_command() {
  echo "docker compose --project-directory \"$DF_HOME\" -f \"$DF_HOME/compose.yaml\" run --rm manager --config /config/manager.toml setup-code"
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

# 2. Is there an install here? Never touch an existing one.
# .installed is written last, only after setup succeeded and the stack answered.
resume=0
if [ -f "$DF_HOME/.installed" ]; then
  echo "deceptionfield is already installed in $DF_HOME"
  if compose ps --status running --services 2>/dev/null | grep -q '^manager$'; then
    echo "  The stack is running."
  else
    echo "  The stack is not running. Start it with: docker compose --project-directory \"$DF_HOME\" up -d"
  fi
  show_ready
  exit 0
fi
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
else
  echo "Resuming an unfinished install in $DF_HOME"
fi

on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ -f "$DF_HOME/compose.yaml" ]; then
    echo "deceptionfield: install did not finish. Look at: docker compose --project-directory \"$DF_HOME\" logs" >&2
    echo "Run this installer again to resume; it will not redo finished steps." >&2
  fi
}

# 3. Deploy files (kept as they are when resuming)
mkdir -p "$DF_HOME"
trap on_exit EXIT
here=
if [ -f "$0" ] && [ -f "$(dirname "$0")/deploy/compose.yaml" ]; then
  here=$(cd "$(dirname "$0")" && pwd)
fi
for f in $FILES; do
  [ "$resume" -eq 1 ] && [ -f "$DF_HOME/$f" ] && continue
  # Write to a temporary file and move it into place only on success, so a truncated
  # download is never kept (a resume would skip an existing file).
  tmp=$(mktemp "$DF_HOME/.$f.XXXXXX")
  if [ -n "$here" ]; then
    cp "$here/deploy/$f" "$tmp" || { rm -f "$tmp"; die "Could not copy $here/deploy/$f"; }
  else
    curl -fsSL "$BASE_URL/$f" -o "$tmp" || { rm -f "$tmp"; die "Could not download $BASE_URL/$f"; }
  fi
  chmod 644 "$tmp"
  mv "$tmp" "$DF_HOME/$f"
done
if [ "$resume" -eq 0 ] || [ ! -f "$DF_HOME/.env" ]; then
cat > "$DF_HOME/.env" <<ENV
DF_HOME=$DF_HOME
DF_IMAGE=$DF_IMAGE
DF_VERSION=$DF_VERSION
DF_MANAGER_PORT=$DF_MANAGER_PORT
DF_SENSOR_PORT=$DF_SENSOR_PORT
COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME
ENV
fi

# 4. Private files, created as the host user (never repeated once manager.toml exists)
if [ "$init_done" -eq 0 ]; then
  echo "Creating configuration and secrets..."
  docker run --rm --user "$(id -u):$(id -g)" -v "$DF_HOME:/data" "$IMAGE" init /data --first-run
fi

# Hand the private directories to the container user (uid 10001) before anything runs as it.
docker run --rm --user 0 --entrypoint chown -v "$DF_HOME:/data" "$IMAGE" -R 10001:10001 /data/manager /data/sensor /data/out

# 5-6. Database, then migrate and seed (setup is idempotent)
echo "Starting the database..."
compose up -d --wait postgres
echo "Setting up the first site and sensor..."
compose run --rm --no-deps -v "$DF_HOME/sensor:/sensor" manager --config /config/manager.toml setup --first-run \
  --sample /opt/app/examples/workspace.yaml --sensor-key-out /sensor/sensor.key </dev/null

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
if [ -n "$code" ]; then
  echo "  Open http://127.0.0.1:$DF_MANAGER_PORT/app/setup and enter this setup code: $code"
  echo "  The code is valid for 24 hours. Get a new one with:"
  echo "    $(setup_code_command)"
else
  show_ready
fi
