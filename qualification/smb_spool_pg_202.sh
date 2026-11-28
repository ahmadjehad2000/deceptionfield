#!/usr/bin/env bash
# Isolated PostgreSQL/manager test adapter for smb_containment_202.py --replay-hook.
set -euo pipefail
: "${DF_SMB_SPOOL_SLOT:?Disposable stopped Samba slot required}"
: "${DF_QUAL_PG_BIN:?Path to the prepared PostgreSQL server binaries}"
: "${DF_QUAL_MANAGER_PYTHON:?Path to the prepared candidate Python interpreter}"
: "${DF_QUAL_MANAGER_WHEEL:?Path to the exact wheel installed in the candidate interpreter}"
: "${DF_QUAL_PG_USER:?Local non-root OS user for disposable PostgreSQL}"
if [[ ${DF_QUAL_SMB_PRIVATE_NET:-} != 1 ]]; then
  export DF_QUAL_SMB_PRIVATE_NET=1
  exec unshare --net -- bash "$0"
fi
[[ $(id -u) == 0 && $(id -u "$DF_QUAL_PG_USER") != 0 ]]
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
python3 -c 'import socket; assert socket.if_nameindex()==[(1,"lo")]'
ip link set lo up
umask 077
work=$(mktemp -d /var/tmp/df202-smb-replay.XXXXXXXX)
server=(runuser -u "$DF_QUAL_PG_USER" -- env "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}")
src=$(realpath "$(dirname "$0")")
cleanup() {
  if [[ -f $work/data/postmaster.pid ]]; then
    "${server[@]}" "$DF_QUAL_PG_BIN/pg_ctl" -D "$work/data" -m fast -w stop
  fi
  case "$work" in /var/tmp/df202-smb-replay.????????) rm -rf -- "$work";; *) return 2;; esac
}
trap cleanup EXIT
mkdir -p "$work/harness/qualification"
cp "$src/smb_spool_replay_202.py" "$work/harness/qualification/"
openssl rand -hex 32 > "$work/pg.pass"
openssl rand -hex 32 > "$work/session.key"
chown -R "$DF_QUAL_PG_USER" "$work"
"${server[@]}" "$DF_QUAL_PG_BIN/initdb" -D "$work/data" -U smbqa --auth=scram-sha-256 \
  --pwfile="$work/pg.pass" --encoding=UTF8 >/dev/null
"${server[@]}" "$DF_QUAL_PG_BIN/pg_ctl" -D "$work/data" -l "$work/pg.log" \
  -o "-p 55434 -h 127.0.0.1 -k $work" -w start
cat > "$work/config.toml" <<'EOF'
secret_file="session.key"
[postgres]
name="postgres"
host="127.0.0.1"
port=55434
user="smbqa"
password_file="pg.pass"
EOF
export DECEPTIONFIELD_CONFIG="$work/config.toml" DJANGO_SETTINGS_MODULE=deceptionfield.settings
cd "$work/harness"
"$DF_QUAL_MANAGER_PYTHON" -m django test qualification.smb_spool_replay_202 --verbosity 1
