#!/usr/bin/env bash
# Run as a non-root Linux user against a freshly installed release wheel.
set -euo pipefail
umask 077
: "${1:?path to the Python environment with the wheel installed}"
runtime="$(realpath "$(dirname "$1")")/$(basename "$1")"
pg_bin=$(realpath "${2:?PostgreSQL server bin directory}")
[[ $(id -u) != 0 && -x $pg_bin/initdb ]]
root=$(realpath "$(dirname "$0")/..")
work=$(mktemp -d)
cleanup() {
    if [[ -f $work/data/postmaster.pid ]]; then "$pg_bin/pg_ctl" -D "$work/data" -m fast -w stop; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cp -r "$root/qualification" "$root/examples" "$root/deployment" "$work/"
openssl rand -hex 32 > "$work/pg.pass"
openssl rand -hex 32 > "$work/session.key"
port=$("$runtime" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"$pg_bin/initdb" -D "$work/data" -U qa --pwfile="$work/pg.pass" --auth=scram-sha-256 --encoding=UTF8 >/dev/null
"$pg_bin/pg_ctl" -D "$work/data" -l "$work/pg.log" -o "-p $port -h 127.0.0.1 -k $work" -w start
cat > "$work/manager.toml" <<EOF
secret_file="session.key"
[postgres]
name="postgres"
host="127.0.0.1"
port=$port
user="qa"
password_file="pg.pass"
[destinations.crash-archive]
type="ndjson"
path="$work/crash.ndjson"
EOF
printf '%s\n' 'from deceptionfield.settings import *' 'DATABASES["default"]["CONN_MAX_AGE"] = 0' > "$work/qa_settings.py"
export DECEPTIONFIELD_CONFIG="$work/manager.toml" DJANGO_SETTINGS_MODULE=qa_settings PYTHONPATH="$work"
cd "$work"
"$runtime" -c 'from importlib.metadata import version; import deceptionfield; assert version("deceptionfield")=="2.0.2"; print(deceptionfield.__file__)'
"$(dirname "$runtime")/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$runtime" -m django makemigrations --check --dry-run
"$runtime" -m django test qualification --pattern 'test*.py' -v 1
"$runtime" -m django test qualification.shift_removal -v 1

