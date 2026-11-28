#!/usr/bin/env bash
# Run as root inside a private, disposable Linux qualification host.
set -euo pipefail
umask 077
if [[ ${1:-} == recover ]]; then
    ip link set lo up
    database=$(mktemp -d /tmp/df202-offline-pg.XXXXXXXX)
    pg=(runuser -u "$LAB_PG_OS_USER" -- env LD_LIBRARY_PATH="$LAB_PG_LIB")
    openssl rand -hex 32 > "$database/password"
    chown "$LAB_PG_OS_USER" "$database" "$database/password"
    cd "$database"
    "${pg[@]}" "$LAB_PG_BIN/initdb" -D data -U offlineqa --auth=scram-sha-256 --pwfile=password --encoding=UTF8 >/dev/null
    "${pg[@]}" "$LAB_PG_BIN/pg_ctl" -D data -l server.log -o "-p 55434 -h 127.0.0.1 -k $database" -w start
    cleanup() {
        "${pg[@]}" "$LAB_PG_BIN/pg_ctl" -D "$database/data" -m fast -w stop
        case "$database" in /tmp/df202-offline-pg.????????) rm -rf -- "$database";; esac
    }
    trap cleanup EXIT
    openssl rand -hex 32 > session.key
    cat > manager.toml <<EOF
secret_file="session.key"
[postgres]
name="postgres"
host="127.0.0.1"
port=55434
user="offlineqa"
password_file="password"
EOF
    export DECEPTIONFIELD_CONFIG="$database/manager.toml" DJANGO_SETTINGS_MODULE=deceptionfield.settings
    cd "$LAB_WORK/harness"
    if [[ "$LAB_SECONDS" == web-* ]]; then
        LD_LIBRARY_PATH="$LAB_PG_LIB" PGPASSWORD=$(cat "$database/password") "$LAB_PG_BIN/createdb" -h 127.0.0.1 -p 55434 -U offlineqa df202_web_guard
        sed -i '1i isolated_qualification=true' "$database/manager.toml"
        sed -i 's/name="postgres"/name="df202_web_guard"/' "$database/manager.toml"
        printf '\n[destinations.archive]\ntype="ndjson"\npath="%s/archive"\n' "$database" >> "$database/manager.toml"
        "$LAB_PYTHON" qualification/web_containment_202.py replay "$LAB_WORK/web-trial/site" "$LAB_WORK/web-replay.json" "$LAB_WEB_CYCLES"
    else
        "$LAB_PYTHON" -m django test qualification.guard_replay_202 --verbosity 1
    fi
    exit
fi

if [[ ${1:-} == service ]]; then
    cd "$LAB_WORK/harness"
    export TMPDIR="$LAB_WORK/tmp"
    if [[ "$LAB_SECONDS" == web-* ]]; then
        exec "$LAB_PYTHON" qualification/web_outage_202.py "$LAB_SECONDS" "$LAB_SSH_ROOT" "$LAB_WORK/package.whl" "$LAB_WORK" "$LAB_WORK/recover.sh"
    fi
    exec "$LAB_PYTHON" qualification/guard_202.py "$LAB_SSH_ROOT" "$LAB_WORK/status.json" \
        --capture "$PWD/qualification/fixtures/guard-ssh-events.json" --offline-seconds "$LAB_SECONDS" \
        --offline-replay "$LAB_WORK/recover.sh"
fi

[[ $# == 9 && $(id -u) == 0 ]] || {
    echo "Usage: $0 signed-bundle public-key-fingerprint python pack-root pg-bin pg-lib pg-os-user {12|259200|web-12|web-72h|web-volume} unit-name" >&2
    exit 2
}
bundle=$(realpath -e "$1")
fingerprint=$2
LAB_PYTHON=$(realpath -s "$3")
LAB_SSH_ROOT=$(realpath -e "$4")
LAB_PG_BIN=$(realpath -e "$5")
LAB_PG_LIB=$(realpath -e "$6")
LAB_PG_OS_USER=$7
LAB_SECONDS=$8
unit=$9
[[ "$unit" =~ ^df202-offline-[a-z0-9-]+$ && "$LAB_PG_OS_USER" != root ]]
case "$LAB_SECONDS" in 12|259200|web-12|web-72h|web-volume) ;; *) exit 2;; esac
id "$LAB_PG_OS_USER" >/dev/null
here=$(dirname "$(realpath -e "$0")")
[[ "$(openssl pkey -pubin -in "$bundle/release.pub" -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)" == "$fingerprint" ]]
(cd "$bundle"; openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig; sha256sum -c SHA256SUMS)
LAB_WORK=$(mktemp -d /var/lib/private/df202-offline.XXXXXXXX)
export LAB_WORK LAB_SECONDS LAB_PYTHON LAB_SSH_ROOT LAB_PG_BIN LAB_PG_LIB LAB_PG_OS_USER
cd "$LAB_WORK"
"$LAB_PYTHON" - "$bundle" <<'PY'
import hashlib, json, sys, tarfile, zipfile
from pathlib import Path
import deceptionfield
base = Path(sys.argv[1])
wheel, = base.glob("*.whl")
sdist, = base.glob("*.tar.gz")
root = Path(deceptionfield.__file__).resolve().parent.parent
with zipfile.ZipFile(wheel) as package:
    members = [name for name in package.namelist() if name.startswith("deceptionfield/") and not name.endswith("/")]
    assert members and all((root / name).read_bytes() == package.read(name) for name in members)
with tarfile.open(sdist) as package:
    package.extractall("source", filter="data")
Path("inputs.json").write_text(json.dumps(dict(wheel=hashlib.sha256(wheel.read_bytes()).hexdigest(),
    sdist=hashlib.sha256(sdist.read_bytes()).hexdigest(), installed_members=len(members)), indent=2))
PY
mkdir -p harness/qualification/fixtures harness/deployment tmp
cp -r source/deceptionfield-2.0.2/deployment/{guard,packs} harness/deployment/
cp "$here"/{guard_202.py,guard_offline_202.py,guard_replay_202.py} harness/qualification/
if [[ "$LAB_SECONDS" == web-* ]]; then
    cp "$bundle"/*.whl package.whl
    cp "$here"/{web_containment_202.py,web_outage_202.py} harness/qualification/
fi
cp "$here/offline_soak_202.sh" run.sh
printf '#!/bin/bash\nexec bash "%s/run.sh" recover\n' "$LAB_WORK" > recover.sh
sha256sum run.sh harness/qualification/*.py > harness.sha256
systemd-run --quiet --unit="$unit" --service-type=exec -p PrivateNetwork=yes -p MemoryMax=1G -p TasksMax=126 -p CPUQuota=100% \
    --setenv=LAB_WORK --setenv=LAB_SECONDS --setenv=LAB_PYTHON --setenv=LAB_SSH_ROOT --setenv=LAB_PG_BIN \
    --setenv=LAB_PG_LIB --setenv=LAB_PG_OS_USER --working-directory "$LAB_WORK" bash "$LAB_WORK/run.sh" service
printf 'unit=%s.service\nwork=%s\n' "$unit" "$LAB_WORK"
