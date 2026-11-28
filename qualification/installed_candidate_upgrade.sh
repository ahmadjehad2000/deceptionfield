#!/usr/bin/env bash
# Supply two separately installed, manifest-verified wheels, old first. Run as a
# non-root user inside a private network namespace with loopback enabled.
set -euo pipefail
umask 077
old=$(realpath "${1:?previous venv directory}")
new=$(realpath "${2:?candidate venv directory}")
pg=$(realpath "${3:?PostgreSQL bin directory}")
[[ $old != "$new" && $(id -u) != 0 ]]
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
qualifier=$(realpath "$(dirname "$0")/namespace_upgrade_202.py")
work=$(mktemp -d)
cleanup() {
    if [[ -f $work/data/postmaster.pid ]]; then "$pg/pg_ctl" -D "$work/data" -m fast -w stop; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
openssl rand -hex 32 > pg.pass
openssl rand -hex 32 > session.key
"$pg/initdb" -D data -U qa --pwfile=pg.pass --auth=scram-sha-256 --encoding=UTF8 >/dev/null
port=$("$new/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"$pg/pg_ctl" -D data -l pg.log -o "-h 127.0.0.1 -k $work -p $port" -w start
PGPASSWORD=$(cat pg.pass) "$pg/createdb" -U qa -h 127.0.0.1 -p "$port" dfns_candidate
cat > manager.toml <<EOF
secret_file="session.key"
[postgres]
name="dfns_candidate"
user="qa"
host="127.0.0.1"
port=$port
password_file="pg.pass"
EOF
export DECEPTIONFIELD_CONFIG="$work/manager.toml" DJANGO_SETTINGS_MODULE=deceptionfield.settings
mkdir fixture
"$old/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$old/bin/python" -m django showmigrations deceptionfield --plan > old.schema
grep -q '0030_gcp_provider_cursor' old.schema
if grep -q '0031_microsoft_placements' old.schema; then exit 1; fi
"$old/bin/python" "$qualifier" seed fixture
"$new/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$new/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$new/bin/python" -m django migrate --check
"$new/bin/python" -m django makemigrations --check --dry-run
"$new/bin/python" "$qualifier" verify fixture
