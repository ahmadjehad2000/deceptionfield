#!/usr/bin/env bash
# Supply two separately installed, manifest-verified wheels, old first. Run as a
# root supervisor inside a private network namespace with loopback enabled.
# PostgreSQL runs as the unprivileged OS user supplied as the fourth argument.
set -euo pipefail
umask 077
old=$(realpath "${1:?previous venv directory}")
new=$(realpath "${2:?candidate venv directory}")
pg=$(realpath "${3:?PostgreSQL bin directory}")
pg_user=${4:?unprivileged PostgreSQL OS user}
[[ $old != "$new" && $(id -u) == 0 && $(id -u "$pg_user") != 0 ]]
own_net=$(readlink /proc/self/ns/net)
init_net=$(readlink /proc/1/ns/net)
[[ $own_net != "$init_net" ]]
as_pg=(runuser -u "$pg_user" -- env LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}")
qualifier=$(realpath "$(dirname "$0")/namespace_upgrade_202.py")
work=$(mktemp -d)
cleanup() {
    if [[ -f $work/data/postmaster.pid ]]; then "${as_pg[@]}" "$pg/pg_ctl" -D "$work/data" -m fast -w stop; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
chmod 0711 "$work"
install -d -m 0700 -o "$pg_user" data socket
openssl rand -hex 32 > pg.pass
chown "$pg_user" pg.pass
openssl rand -hex 32 > session.key
"${as_pg[@]}" "$pg/initdb" -D data -U qa --pwfile=pg.pass --auth=scram-sha-256 --encoding=UTF8 >/dev/null
port=$("$new/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"${as_pg[@]}" "$pg/pg_ctl" -D data -l data/server.log -o "-h 127.0.0.1 -k $work/socket -p $port" -w start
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
grep -Fq '[X]  deceptionfield.0030_gcp_provider_cursor' old.schema
if grep -q '0033_retentionreceipt' old.schema; then exit 1; fi
"$old/bin/python" "$qualifier" seed fixture
"$new/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$new/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate
"$new/bin/python" -m django migrate --check
"$new/bin/python" -m django makemigrations --check --dry-run
"$new/bin/python" "$qualifier" verify fixture
