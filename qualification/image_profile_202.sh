#!/usr/bin/env bash
# Run from a fresh Linux source checkout/archive with Docker Compose and OpenSSL.
# The source must contain no prior .local/compose and must be writable by this user.
set -euo pipefail
umask 077
root=$(pwd -P)
out=$(realpath -e "${1:?supply an empty evidence directory}")
test -f "$root/qualification/compose-init.py"
test ! -e "$root/.local/compose"
test -d "$out" && test -z "$(ls -A "$out")"
scratch=$(mktemp -d)
project="df202-img-$(date +%s)-$$"
manager="df202-img-manager:$project"
database="df202-img-database:$project"
legacy="$project-legacy"
volume="$project-legacy-data"
old=postgres:16@sha256:820b1558a744efeda508506fd85bff573cec8b6941ff4790ef4884a526dd6e86
export COMPOSE_PROJECT_NAME="$project"
export COMPOSE_FILE="$root/compose.yaml:$scratch/compose.yaml"
cat > "$scratch/compose.yaml" <<YAML
services:
  manager: {image: "$manager", mem_limit: 320m}
  worker: {image: "$manager", mem_limit: 256m}
  sensor: {image: "$manager", mem_limit: 192m}
  intel-worker: {image: "$manager"}
  postgres: {image: "$database", mem_limit: 384m}
  ingress:
    ports: !reset []
    mem_limit: 64m
  collector: {mem_limit: 64m}
networks:
  database: {internal: true, ipam: {config: [{subnet: 10.248.247.0/28}]}}
  wire: {internal: true, ipam: {config: [{subnet: 10.248.247.16/28}]}}
  emulation: {internal: true, ipam: {config: [{subnet: 10.248.247.32/28}]}}
  entry: {internal: true, ipam: {config: [{subnet: 10.248.247.48/28}]}}
YAML
cleanup() {
    docker compose down --volumes --remove-orphans >&2 || true
    if [ "$(docker inspect -f '{{index .Config.Labels "df202.fixture"}}' "$legacy" 2>/dev/null || true)" = "$project" ]; then
        docker rm -f "$legacy" >/dev/null
    fi
    if [ "$(docker volume inspect -f '{{index .Labels "df202.fixture"}}' "$volume" 2>/dev/null || true)" = "$project" ]; then
        docker volume rm "$volume" >/dev/null
    fi
    rm -f -- "$scratch/db.pass" "$scratch/rows.sql" "$scratch/legacy.dump" "$scratch/source.dump" "$scratch/a" "$scratch/b" "$scratch/blocked.log" "$scratch/compose.yaml"
    rmdir "$scratch"
}
trap cleanup EXIT
docker compose config --format json | python3 -c 'import json,sys; c=json.load(sys.stdin); assert all(n.get("internal") for n in c["networks"].values()); assert all(not s.get("ports") for s in c["services"].values())'
python3 qualification/compose-init.py
for try in $(seq 1 45); do
    if docker compose exec -T sensor python -c "from urllib.request import urlopen; assert b'Sample inventory' in urlopen('http://127.0.0.1:18721/build-inventory',timeout=2).read()" 2>/dev/null; then break; fi
    sleep 1
done
found=false
for try in $(seq 1 45); do
    if docker compose exec -T worker python -c "import json; from pathlib import Path; assert any(r['site']=='north' and r['sensor']=='build' and r['outcome']=='served' for r in map(json.loads,Path('/out/archive.ndjson').read_text().splitlines()))" 2>/dev/null; then found=true;break;fi
    sleep 1
done
test "$found" = true
docker compose exec -T manager python -c "import os;os.environ.update(DJANGO_SETTINGS_MODULE='deceptionfield.settings',DECEPTIONFIELD_CONFIG='/config/manager.toml');import django;django.setup();from deceptionfield.models import Finding,Sensor;s=Sensor.objects.get(pk='build');assert s.bootstrap_hash is None and s.report['contract']==5 and s.report['listeners']['archive']['ready'];assert Finding.objects.filter(rule='restricted-retrieval').count()==1"
docker compose exec -T postgres test -s /var/lib/postgresql/data/DF_ALPINE_PROFILE
docker compose stop manager worker sensor collector ingress
newpg=$(docker compose ps -q postgres)
# Restore a real Django database on the original (glibc) server, then take a new
# logical dump there. Neither database has a network path to the operator's site.
openssl rand -hex 32 > "$scratch/db.pass"
docker volume create --label "df202.fixture=$project" "$volume" >/dev/null
docker run -d --name "$legacy" --network none --memory 384m --label "df202.fixture=$project" \
    -v "$volume:/var/lib/postgresql/data" -v "$scratch/db.pass:/run/fixture.pass:ro" \
    -e POSTGRES_PASSWORD_FILE=/run/fixture.pass -e POSTGRES_DB=deceptionfield -e POSTGRES_USER=rf "$old" >/dev/null
for try in $(seq 1 45); do
    if docker exec "$legacy" pg_isready -h 127.0.0.1 -U rf -d deceptionfield >/dev/null; then break; fi
    sleep 1
done
docker exec "$newpg" pg_dump --no-owner --format=custom -U rf deceptionfield > "$scratch/source.dump"
docker exec -i "$legacy" pg_restore --exit-on-error --single-transaction --no-owner -U rf -d deceptionfield < "$scratch/source.dump"
# Portable C collation, actual UTF-8 rows and unique-index comparison.
docker exec -i "$legacy" psql -X -q -v ON_ERROR_STOP=1 -U rf deceptionfield <<'SQL'
CREATE TABLE df_unicode(id integer PRIMARY KEY, value text COLLATE "C" UNIQUE);
INSERT INTO df_unicode VALUES(1,'الأردن'),(2,'España'),(3,'Ångström');
SQL
docker exec "$legacy" pg_dump --no-owner --format=custom -U rf deceptionfield > "$scratch/legacy.dump"
docker exec "$newpg" createdb -U rf -T template0 --locale=C -E UTF8 df_migrated
docker exec -i "$newpg" pg_restore --exit-on-error --single-transaction --no-owner -U rf -d df_migrated < "$scratch/legacy.dump"
cat > "$scratch/rows.sql" <<'SQL'
SELECT format('SELECT %L, count(*), md5(COALESCE(string_agg(row_to_json(t)::text, chr(10) ORDER BY row_to_json(t)::text COLLATE "C"), '''')) FROM %I.%I t',tablename,schemaname,tablename)
FROM pg_tables WHERE schemaname='public' ORDER BY tablename COLLATE "C" \gexec
SQL
docker exec -i "$legacy" psql -X -Atq -v ON_ERROR_STOP=1 -U rf deceptionfield < "$scratch/rows.sql" > "$scratch/a"
docker exec -i "$newpg" psql -X -Atq -v ON_ERROR_STOP=1 -U rf df_migrated < "$scratch/rows.sql" > "$scratch/b"
cmp "$scratch/a" "$scratch/b"
old_version=$(docker exec "$legacy" postgres --version)
docker stop "$legacy" >/dev/null
set +e
docker run --rm --network none --read-only -v "$volume:/var/lib/postgresql/data:ro" "$database" > "$scratch/blocked.log" 2>&1
rc=$?
set -e
test "$rc" = 78
grep -q 'Existing database has no matching' "$scratch/blocked.log"
docker restart "$newpg" >/dev/null
for try in $(seq 1 45); do
    if docker exec "$newpg" pg_isready -U rf -d df_migrated >/dev/null; then break; fi
    sleep 1
done
test "$(docker exec "$newpg" psql -XAt -U rf df_migrated -c 'SELECT count(*) FROM df_unicode')" = 3
python3 - "$scratch/a" "$project" "$manager" "$database" "$old_version" "$out/profile.json" <<'PY'
import hashlib,json,pathlib,subprocess,sys
path,project,manager,database,old,out=sys.argv[1:]
rows=pathlib.Path(path).read_text().splitlines()
assert len(rows)>=43 and any(r.startswith('deceptionfield_observation|') for r in rows)
def docker(*args):
    return subprocess.check_output(['docker',*args],text=True).strip()
result=dict(project=project,host_ports=0,internal_networks=4,source='Django migrations, HTTP enrollment/restricted GET, finding and worker archive',
            wire_contract=5,registered_sensor=True,restricted_finding_count=1,archive_written=True,
            glibc_source_postgres=old,matching_tables=len(rows),matching_rows=sum(int(row.split('|')[1]) for row in rows),
            full_table_summary_sha256=hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest(),unicode_rows=3,
            unmarked_physical_volume_refusal=78,marked_volume_restart=True,
            manager=manager,database=database,manager_image=docker('image','inspect',manager,'--format','{{.Id}}'),
            database_image=docker('image','inspect',database,'--format','{{.Id}}'),
            postgres_version=docker('run','--rm','--network','none','--entrypoint','postgres',database,'-V'),
            manager_versions=docker('run','--rm','--network','none','--entrypoint','python',manager,'-c',
            "import os,platform,sys,django,psycopg;print(os.getuid(),platform.machine(),sys.version.split()[0],django.get_version(),psycopg.__version__)"))
pathlib.Path(out).write_text(json.dumps(result,indent=2)+'\n')
PY
