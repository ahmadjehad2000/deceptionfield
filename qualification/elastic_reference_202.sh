#!/usr/bin/env bash
# Run as root in disposable Debian / WSL, using a nonroot UID-1000 installed candidate runtime.
# Arguments: signed bundle, expected raw Ed25519 public key SHA-256, dependency venv, empty output directory, expected wheel SHA-256, uv binary.
set -euo pipefail
umask 077
bundle=$(realpath -e "$1"); expected=$2; runtime=$(realpath -e "$3"); output=$(realpath -e "$4")
wheel_digest=$5; uv=$(realpath -e "$6"); unpriv=(setpriv --reuid=1000 --regid=1000 --clear-groups)
repo=$(cd "$(dirname "$0")/.." && pwd); pkg="$repo/deployment/integrations/elastic-2.0.2"
[[ $(id -u) = 0 && -d "$output" && -z $(ls -A "$output") && "$expected" =~ ^[0-9a-f]{64}$ ]]
test "$(openssl pkey -pubin -in "$bundle/release.pub" -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)" = "$expected"
(cd "$bundle"; openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig; sha256sum -c SHA256SUMS)
wheel="$bundle/deceptionfield-2.0.2-py3-none-any.whl"
[[ "$wheel_digest" =~ ^[0-9a-f]{64}$ ]]
test "$(sha256sum "$wheel" | cut -d' ' -f1)" = "$wheel_digest"
lab=$(mktemp -d /tmp/df202-elastic.XXXXXXXX); project=$(basename "$lab" | tr '[:upper:].' '[:lower:]-')
es='docker.elastic.co/elasticsearch/elasticsearch:8.17.10@sha256:cff047b5ac7bc2c8a470b49c5733e64c1689024455e85630288ef5d9a810f6ca'
kb='docker.elastic.co/kibana/kibana:8.17.10@sha256:a4a7d98dad6145cff03d1bcff38462876348dbd64eca12ded61b94dbb1b5398e'
pg='postgres:16@sha256:820b1558a744efeda508506fd85bff573cec8b6941ff4790ef4884a526dd6e86'
cleanup(){
    for name in kb es pg; do
        if [[ $(docker inspect -f '{{index .Config.Labels "df202.qa"}}' "$project-$name" 2>/dev/null) = "$project" ]]; then
            docker rm -fv "$project-$name" >/dev/null
        fi
    done
    if [[ $(docker network inspect -f '{{index .Labels "df202.qa"}}' "$project" 2>/dev/null) = "$project" ]]; then
        docker network rm "$project" >/dev/null
    fi
    if [[ "$lab" == /tmp/df202-elastic.???????? && $(realpath -e "$lab") = "$lab" ]]; then rm -rf --one-file-system -- "$lab"; fi
}
trap cleanup EXIT
for image in "$es" "$kb" "$pg"; do docker image inspect "$image" >/dev/null; done
# Refuse collision with any Docker subnet or a locally routed private subnet.
docker network inspect --format '{{json .IPAM.Config}}' $(docker network ls -q) >"$lab/ipam.ndjson"
ip -j -4 route >"$lab/routes.json"
python3 - "$lab" <<'PY'
from ipaddress import ip_network
from pathlib import Path
import json,sys
root=Path(sys.argv[1]); ranges=[cfg.get("Subnet") for line in (root/"ipam.ndjson").read_text().splitlines() for cfg in json.loads(line) or []]
ranges += [r["dst"] for r in json.loads((root/"routes.json").read_text()) if r.get("dst","default")!="default"]
target=ip_network("10.248.244.0/28")
assert not any(ip_network(r,strict=False).overlaps(target) for r in ranges if r and ":" not in r)
PY
docker network create --internal --subnet 10.248.244.0/28 --label "df202.qa=$project" "$project" >/dev/null
cd "$lab"; mkdir tls kibana-tls
for n in es pg manager; do openssl rand -hex 32 >"$n.pass"; done
openssl req -new -x509 -nodes -newkey rsa:2048 -days 2 -subj /CN=df202-qa -keyout ca.key -out tls/ca.crt 2>/dev/null
cp tls/ca.crt kibana-tls/
for spec in 'tls/server elastic 10.248.244.10' 'kibana-tls/server kibana 10.248.244.12' 'manager-server localhost 127.0.0.1' 'lure localhost 127.0.0.1'; do
    read -r key host ip <<<"$spec"
    openssl req -nodes -newkey rsa:2048 -new -subj "/CN=$host" -keyout "$key.key" -out req.csr 2>/dev/null
    echo "subjectAltName=DNS:$host,IP:$ip" >req.ext
    openssl x509 -req -in req.csr -CA tls/ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile req.ext -out "$key.crt" 2>/dev/null
done
cp es.pass tls/bootstrap; chmod 600 tls/bootstrap
cp -a "$runtime" runtime
chown -R 1000:1000 "$lab"
"${unpriv[@]}" env UV_CACHE_DIR="$lab/uv-cache" "$uv" --offline pip install --no-index --no-deps --reinstall --python "$lab/runtime/bin/python" "$wheel"
ca=$("${unpriv[@]}" "$lab/runtime/bin/python" -c 'import certifi;print(certifi.where())')
ca=$(realpath -e "$ca"); [[ "$ca" == "$lab/runtime/"* && -f "$ca" && $(stat -c %h "$ca") = 1 ]]
"${unpriv[@]}" sh -c 'cat "$1" >>"$2"' sh "$lab/tls/ca.crt" "$ca"
chown -R 1000:1000 "$lab"
common=(--label "df202.qa=$project" --network "$project")
docker run -d "${common[@]}" --name "$project-es" --network-alias elastic --ip 10.248.244.10 --memory=1200m --cpus=2 -v "$lab/tls:/usr/share/elasticsearch/config/qa:ro" -e discovery.type=single-node -e xpack.security.enabled=true -e xpack.security.enrollment.enabled=false -e xpack.security.http.ssl.enabled=true -e xpack.security.http.ssl.key=qa/server.key -e xpack.security.http.ssl.certificate=qa/server.crt -e xpack.security.authc.api_key.enabled=true -e ELASTIC_PASSWORD_FILE=/usr/share/elasticsearch/config/qa/bootstrap -e 'ES_JAVA_OPTS=-Xms384m -Xmx384m' "$es" >/dev/null
printf 'POSTGRES_PASSWORD=%s\nPOSTGRES_DB=manager\n' "$(cat pg.pass)" >pg.env
docker run -d "${common[@]}" --name "$project-pg" --ip 10.248.244.11 --memory=384m --env-file pg.env "$pg" >/dev/null
printf 'user = "elastic:%s"\n' "$(cat es.pass)" >curl.auth
request=(curl --silent --show-error --fail --connect-timeout 5 --max-time 12 --config curl.auth --cacert tls/ca.crt)
esurl=https://10.248.244.10:9200; kburl=https://10.248.244.12:5601
await_ready(){ for _ in $(seq 1 150); do if "${request[@]}" "$1" -o /dev/null 2>/dev/null; then return 0; fi; sleep 2; done; return 1; }
await_ready "$esurl"
"${request[@]}" -XPOST "$esurl/_security/service/elastic/kibana/credential/token/qa" -o kb-token.json
cat >kb.env <<EOF
ELASTICSEARCH_HOSTS=https://elastic:9200
ELASTICSEARCH_SSL_CERTIFICATEAUTHORITIES=/usr/share/kibana/config/qa/ca.crt
ELASTICSEARCH_SERVICEACCOUNTTOKEN=$(python3 -c 'import json;print(json.load(open("kb-token.json"))["token"]["value"])')
SERVER_SSL_ENABLED=true
SERVER_SSL_CERTIFICATE=/usr/share/kibana/config/qa/server.crt
SERVER_SSL_KEY=/usr/share/kibana/config/qa/server.key
XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY=$(openssl rand -hex 32)
XPACK_SECURITY_ENCRYPTIONKEY=$(openssl rand -hex 32)
XPACK_REPORTING_ENCRYPTIONKEY=$(openssl rand -hex 32)
XPACK_FLEET_ISAIRGAPPED=true
TELEMETRY_ENABLED=false
NODE_OPTIONS=--max-old-space-size=780
EOF
docker run -d "${common[@]}" --name "$project-kb" --network-alias kibana --ip 10.248.244.12 --memory=1500m --cpus=2 -v "$lab/kibana-tls:/usr/share/kibana/config/qa:ro" --env-file kb.env "$kb" >/dev/null
await_ready "$kburl/api/status"
jsonreq=("${request[@]}" -H 'Content-Type: application/json'); rule=("${jsonreq[@]}" -H 'kbn-xsrf: qualification')
"${jsonreq[@]}" -XPUT -d @"$pkg/pipeline.json" "$esurl/_ingest/pipeline/deceptionfield-observation-v1" >/dev/null
"${jsonreq[@]}" -XPUT -d @"$pkg/index-template.json" "$esurl/_index_template/deceptionfield-observation-v1" >/dev/null
"${jsonreq[@]}" -XPUT -d '{"settings":{"number_of_replicas":0}}' "$esurl/deceptionfield-observations-qa" >/dev/null
for spec in "$pkg"/rule-*.json; do
    "${rule[@]}" -d @"$spec" "$kburl/api/detection_engine/rules" >/dev/null
done
key(){ "${jsonreq[@]}" -d "$2" "$esurl/_security/api_key" | python3 -c 'import json,sys;print(json.load(sys.stdin)["encoded"])' >"$1"; }
key writer.key '{"name":"qa-writer","role_descriptors":{"writer":{"indices":[{"names":["deceptionfield-observations-qa"],"privileges":["index","read"]}]}}}'
key reader.key '{"name":"qa-reader","role_descriptors":{"reader":{"indices":[{"names":["deceptionfield-observations-qa",".alerts-security.alerts-default"],"privileges":["read"]}]}}}'
cat >manager.toml <<'EOF'
secret_file="manager.pass"
hosts=["127.0.0.1"]
[postgres]
host="10.248.244.11"
port=5432
name="manager"
user="postgres"
password_file="pg.pass"
[destinations.elastic]
type="elastic"
url="https://10.248.244.10:9200"
index="deceptionfield-observations-qa"
key_file="writer.key"
soc_context_sites=["qual"]
EOF
cat >sensor.toml <<'EOF'
spool="spool.db"
manager="https://127.0.0.1:18443"
manager_ca_file="tls/ca.crt"
credential_file="sensor.key"
bind="127.0.0.1"
cert="lure.crt"
key="lure.key"
interval=0.25
EOF
chown 1000:1000 manager.toml sensor.toml reader.key writer.key
pid=$(docker inspect --format '{{.State.Pid}}' "$project-es"); py="$lab/runtime/bin/python"
inlab=(nsenter -t "$pid" -n -- setpriv --reuid=1000 --regid=1000 --clear-groups)
DECEPTIONFIELD_CONFIG="$lab/manager.toml" DJANGO_SETTINGS_MODULE=deceptionfield.settings "${inlab[@]}" "$py" -m django migrate --noinput >/dev/null
"${inlab[@]}" "$py" -P "$repo/qualification/elastic_live_202.py" "$lab" "$repo" "$bundle"
install -m 0600 evidence.json "$output/evidence.json"
"${inlab[@]}" "$py" -P "$repo/qualification/elastic_latency_202.py" "$lab"
install -m 0600 latency.json "$output/latency.json"
"${inlab[@]}" /usr/bin/python3 - "$py" "$pkg/verify_alert.py" <<'PY'
import json,subprocess,sys
from pathlib import Path
e=json.loads(Path("evidence.json").read_text()); receipts=[]
for row in e["rows"]:
    if not row["finding"]: continue
    result=subprocess.check_output([sys.argv[1],sys.argv[2],"--origin","https://10.248.244.10:9200","--index",e["source_index"],"--space","default","--site","qual","--sensor",row["sensor"],"--event",row["event_id"],"--rule",row["rule_id"],"--key-file","reader.key","--ca-file","tls/ca.crt"])
    item=json.loads(result); assert item["alert_id"]==row["alert"]["document_id"]; receipts.append(item)
Path("reader-evidence.json").write_text(json.dumps(receipts,indent=2)+"\n")
PY
install -m 0600 reader-evidence.json "$output/reader-evidence.json"
"${inlab[@]}" "$py" -P "$repo/qualification/elastic_case_202.py" "$lab"
install -m 0600 case-evidence.json "$output/case-evidence.json"
