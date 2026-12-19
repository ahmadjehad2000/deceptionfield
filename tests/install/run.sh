#!/usr/bin/env bash
# End-to-end test of install.sh. Set DF_E2E_SKIP_BUILD=1 to use an existing deceptionfield:e2e image instead of building. Needs Linux, Docker with compose v2, curl and free ports (DF_MANAGER_PORT/DF_SENSOR_PORT, default 19720/19721).
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
IMG=deceptionfield:e2e
fails=0
MP=${DF_MANAGER_PORT:-19720}
SP=${DF_SENSOR_PORT:-19721}
export DF_MANAGER_PORT=$MP DF_SENSOR_PORT=$SP
export COMPOSE_PROJECT_NAME=deceptionfield-e2e  # keep clear of a real install
homes=()
helpers=()
stubs=()

ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

newhome() { NEWHOME=$(mktemp -d); homes+=("$NEWHOME"); }
# Files end up owned by uid 10001, so read and delete them through Docker.
cat_file() { docker run --rm --entrypoint cat -v "$1:/d:ro" "$IMG" "/d/$2"; }
cleanup() {
  for d in "${homes[@]}"; do
    docker compose --project-directory "$d" -f "$d/compose.yaml" down -v >/dev/null 2>&1 || true
    docker run --rm --user 0 --entrypoint sh -v "$d:/d" "$IMG" -c 'rm -rf /d/* /d/.[!.]*' >/dev/null 2>&1
    rmdir "$d" 2>/dev/null
    docker volume rm -f deceptionfield-e2e_database >/dev/null 2>&1
  done
  for p in "${helpers[@]}"; do kill "$p" 2>/dev/null; done
  for s in "${stubs[@]}"; do rm -rf "$s"; done
}
trap cleanup EXIT

if [ "${DF_E2E_SKIP_BUILD:-0}" = 1 ]; then
  echo "== using prebuilt $IMG"
  docker image inspect "$IMG" >/dev/null 2>&1 || { echo "FAIL prebuilt image $IMG not found"; exit 1; }
else
  echo "== build $IMG"
  docker build -q -t "$IMG" . >/dev/null || { echo "FAIL build"; exit 1; }
fi

echo "== install"
newhome; HOME_A=$NEWHOME
start=$(date +%s)
installlog=$(mktemp); stubs+=("$installlog")  # removed by cleanup
DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_A ./install.sh 2>&1 | tee "$installlog"
rc=${PIPESTATUS[0]}
elapsed=$(( $(date +%s) - start ))
echo "install exit=$rc elapsed=${elapsed}s"
check "install_succeeds" test "$rc" -eq 0
check "install_under_300s" test "$elapsed" -lt 300

echo "== first-run setup code"
setup_code=$(sed -n 's/.*enter this setup code: //p' "$installlog" | tr -d '\r')
check "installer_prints_setup_code" test -n "$setup_code"
check "installer_prints_setup_url" grep -q "Open http://127.0.0.1:$MP/app/setup and enter this setup code: " "$installlog"
check "no_operator_pass_file" test -z "$(docker run --rm --entrypoint sh -v "$HOME_A/manager:/d:ro" "$IMG" -c 'ls /d | grep operator.pass')"
check "installer_prints_no_password" test -z "$(grep -i 'operator.pass\|password' "$installlog")"
check "app_shell_200" sh -c 'curl -s -o /tmp/df-app.$$ -w "%{http_code}" "$1" | grep -q 200 && grep -qi "<div id=\"root\"" /tmp/df-app.$$; rc=$?; rm -f /tmp/df-app.$$; exit $rc' _ "http://127.0.0.1:$MP/app/"
asset=$(curl -s http://127.0.0.1:$MP/app/ | sed -n 's/.*src="\(\/static\/console\/assets\/[^"]*\.js\)".*/\1/p' | head -1)
check "console_asset_200" test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$MP$asset")" = 200
jar=$(mktemp)
out=$(curl -s -c "$jar" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"code\":\"$setup_code\",\"username\":\"first-admin\",\"password\":\"e2e-password-12345\"}" \
  http://127.0.0.1:$MP/api/v1/setup/admin)
echo "setup/admin -> $out"
check "setup_admin_201" test "$out" = 201
me=$(curl -s -b "$jar" http://127.0.0.1:$MP/api/v1/me)
echo "me -> $me"
check "session_me_works" sh -c 'echo "$1" | grep -q first-admin' _ "$me"
again=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"code\":\"$setup_code\",\"username\":\"second\",\"password\":\"e2e-password-12345\"}" \
  http://127.0.0.1:$MP/api/v1/setup/admin)
check "setup_code_single_use" test "$again" != 201
rm -f "$jar"

code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$SP/build-inventory)
check "sensor_build_inventory_200" test "$code" = 200

echo "== idempotent"
before=$(cat_file "$HOME_A/manager" manager.key | sha256sum)
again=$(DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_A ./install.sh 2>&1); rc=$?
after=$(cat_file "$HOME_A/manager" manager.key | sha256sum)
check "test_install_is_idempotent_exit" test "$rc" -eq 0
check "test_install_is_idempotent_key" test "$before" = "$after"
check "installed_prints_no_stale_code" sh -c '! echo "$1" | grep -q "enter this setup code" && echo "$1" | grep -q "setup-code"' _ "$again"
check "test_install_is_idempotent_message" sh -c 'echo "$1" | grep -q "already installed"' _ "$again"
check "installed_reports_running" sh -c 'echo "$1" | grep -q "The stack is running"' _ "$again"
check "no_temp_files_left" test -z "$(ls -A "$HOME_A" | grep '^\.[a-z.]*\.[A-Za-z0-9]\{6\}$')"
docker compose --project-directory "$HOME_A" -f "$HOME_A/compose.yaml" stop >/dev/null 2>&1
stopped=$(DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_A ./install.sh 2>&1)
check "installed_reports_not_running" sh -c 'echo "$1" | grep -q "not running" && echo "$1" | grep -q "up -d"' _ "$stopped"

echo "== port_in_use"
docker compose --project-directory "$HOME_A" -f "$HOME_A/compose.yaml" down -v >/dev/null 2>&1
newhome; HOME_B=$NEWHOME
if command -v nc >/dev/null 2>&1 && nc -h 2>&1 | grep -q OpenBSD; then nc -l "$MP" >/dev/null 2>&1 &
 elif command -v nc >/dev/null 2>&1; then nc -l -p "$MP" >/dev/null 2>&1 &
 else python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind((\"127.0.0.1\",$MP));s.listen();time.sleep(60)" &
 fi
helpers+=($!)
sleep 1
msg=$(DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_B ./install.sh 2>&1); rc=$?
kill "${helpers[-1]}" 2>/dev/null
check "port_in_use_nonzero" test "$rc" -ne 0
check "port_in_use_message" sh -c 'echo "$1" | grep -q "$2" && echo "$1" | grep -q DF_MANAGER_PORT' _ "$msg" "$MP"
check "port_in_use_leaves_home_empty" test -z "$(ls -A "$HOME_B")"

echo "== preflight"
newhome
msg=$(env -i PATH=/nonexistent HOME="$HOME" DF_HOME="$NEWHOME" /bin/sh ./install.sh 2>&1); rc=$?
check "preflight_nonzero" test "$rc" -ne 0
check "preflight_message" sh -c 'echo "$1" | grep -q "Docker is required"' _ "$msg"

# A stub `docker` first on PATH: forwards to the real one except for the failure named in STUB.
STUBDIR=$(mktemp -d); stubs+=("$STUBDIR")
REAL_DOCKER=$(command -v docker)
cat > "$STUBDIR/docker" <<STUB
#!/bin/sh
case "\$STUB:\$1" in
  compose_v1:compose) [ "\$2" = version ] && exit 1 ;;
  no_socket:info) exit 1 ;;
  setup_once:compose)
    case " \$* " in *" setup "*) if [ ! -e "\$STUB_FLAG" ]; then : > "\$STUB_FLAG"; echo "stub: setup failed" >&2; exit 1; fi ;; esac ;;
esac
exec "$REAL_DOCKER" "\$@"
STUB
chmod +x "$STUBDIR/docker"

echo "== preflight (stubbed docker)"
for mode in compose_v1:"Docker Compose v2 is required" no_socket:"Cannot talk to the Docker daemon"; do
  newhome
  msg=$(STUB=${mode%%:*} PATH="$STUBDIR:$PATH" DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$NEWHOME ./install.sh 2>&1); rc=$?
  check "preflight_${mode%%:*}_nonzero" test "$rc" -ne 0
  check "preflight_${mode%%:*}_message" sh -c 'echo "$1" | grep -q "$2"' _ "$msg" "${mode#*:}"
  check "preflight_${mode%%:*}_leaves_home_empty" test -z "$(ls -A "$NEWHOME")"
done

echo "== resume after failed setup"
newhome; HOME_C=$NEWHOME
flag=$(mktemp -u)
msg=$(STUB=setup_once STUB_FLAG=$flag PATH="$STUBDIR:$PATH" DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_C ./install.sh 2>&1); rc=$?
check "resume_first_run_fails" test "$rc" -ne 0
check "resume_prints_logs_hint" sh -c 'echo "$1" | grep -q "docker compose --project-directory"' _ "$msg"
check "resume_no_marker_yet" test ! -e "$HOME_C/.installed"
k1=$(cat_file "$HOME_C/manager" manager.key | sha256sum)
msg=$(DF_IMAGE=deceptionfield DF_VERSION=e2e DF_HOME=$HOME_C ./install.sh 2>&1); rc=$?
k2=$(cat_file "$HOME_C/manager" manager.key | sha256sum)
[ "$rc" -eq 0 ] || echo "$msg" | tail -15
check "resume_second_run_succeeds" test "$rc" -eq 0
check "resume_key_unchanged" test "$k1" = "$k2"
check "resume_marker_written" test -e "$HOME_C/.installed"
check "resume_says_resuming" sh -c 'echo "$1" | grep -q "Resuming"' _ "$msg"
rm -f "$flag"

echo "elapsed=${elapsed}s fails=$fails"
exit "$fails"
