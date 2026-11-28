#!/usr/bin/env bash
# Rehearse retention and both sides of restore admission with a verified installed
# wheel. Every database and the one-use checkpoint signer live in the disposable lab.
set -euo pipefail
umask 077
runtime=$(realpath "${1:?installed venv directory}")
pg=$(realpath "${2:?PostgreSQL server bin directory}")
[[ $(id -u) != 0 && -x $pg/pg_restore ]]
work=$(mktemp -d)
cleanup() {
    if [[ -f $work/data/postmaster.pid ]]; then "$pg/pg_ctl" -D "$work/data" -m fast -w stop >/dev/null; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
openssl rand -hex 32 > pg.pass
openssl rand -hex 32 > session.key
export PGHOST=127.0.0.1 PGUSER=qa
PGPORT=$("$runtime/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export PGPORT
"$pg/initdb" -D data -U qa --pwfile=pg.pass --auth=scram-sha-256 --encoding=UTF8 >/dev/null
"$pg/pg_ctl" -D data -l server.log -o "-p $PGPORT -h 127.0.0.1 -k $work" -w start >/dev/null
printf '127.0.0.1:%s:*:qa:%s\n' "$PGPORT" "$(cat pg.pass)" > pgpass
export PGPASSFILE="$work/pgpass"
for db in authoritative earlier latest; do
    "$pg/createdb" "$db"
    cat > "$db.toml" <<EOF
secret_file="session.key"
recovery_deployment_id="retention-qualification"
[postgres]
name="$db"
user="qa"
port=$PGPORT
host="127.0.0.1"
password_file="pg.pass"
EOF
done
export DECEPTIONFIELD_CONFIG="$work/authoritative.toml" DJANGO_SETTINGS_MODULE=deceptionfield.settings
"$runtime/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" migrate >/dev/null
"$runtime/bin/python" - <<'PY'
import django
from datetime import timedelta
from uuid import uuid4
from django.utils.timezone import now
django.setup()
from deceptionfield.models import Site, Sensor, Revision, Observation
site = Site.objects.create(name="records")
sensor = Sensor.objects.create(name="demo", site=site, credential="!fixture")
revision = Revision.objects.create(sensor=sensor, digest="fixture", manifest={})
stamp = now() - timedelta(days=10)
Observation.objects.create(sensor=sensor, revision=revision, event_id=uuid4(), observed=stamp,
                           ingested=stamp, listener="fixture", peer="192.0.2.1", action="GET", outcome="served")
PY
"$pg/pg_dump" -Fc -f earlier.dump authoritative
"$runtime/bin/deceptionfield" --config "$DECEPTIONFIELD_CONFIG" retention records 2 --execute > decision.json
"$runtime/bin/python" -c 'import json; assert json.load(open("decision.json"))["observations_deleted"] == 1'
"$pg/pg_dump" -Fc -f latest.dump authoritative
gate=("$runtime/bin/python" -m deceptionfield.restore_gate)
"${gate[@]}" --config authoritative.toml capture --sequence 2 --output checkpoint.json
openssl genpkey -algorithm ed25519 -out fixture.key
openssl pkey -in fixture.key -pubout -out fixture.pub
openssl pkeyutl -sign -rawin -inkey fixture.key -in checkpoint.json -out checkpoint.sig
flags=(--checkpoint checkpoint.json --signature checkpoint.sig --public-key fixture.pub
       --latest-sequence 2 --latest-sha256 "$(sha256sum checkpoint.json | cut -d' ' -f1)" --max-age-seconds 300)
for db in earlier latest; do "$pg/pg_restore" --exit-on-error --single-transaction -d "$db" "$db.dump"; done
if "${gate[@]}" --config earlier.toml verify "${flags[@]}" >earlier.out 2>&1; then
    echo 'The obsolete snapshot passed restore admission' >&2
    exit 1
fi
"$runtime/bin/python" - <<'PY'
import json
result = json.load(open("earlier.out"))
assert result["decision"] == "hold" and "deceptionfield_observation" in result["reason"]
assert "deceptionfield_retentionreceipt" in result["reason"]
print(json.dumps(result))
PY
"${gate[@]}" --config latest.toml verify "${flags[@]}"
