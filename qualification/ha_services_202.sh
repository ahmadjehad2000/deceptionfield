# Sourced by ha_guests_202.sh when a manager image is explicitly supplied.
prepare_services() {
    [[ "$app_image" == df202-ha-app:local-20261128 ]]
    docker image inspect "$app_image" --format '{{.Id}}' > app-image
    [[ $(cat app-image) == sha256:ea9cc46537d08a5ab08c6eaa9eb1c0465b8715e385c74feb39a20c16730a8a4d ]]
    local container
    container=$(docker create --network none "$app_image")
    trap 'docker rm -v "$container" >/dev/null' EXIT
    mkdir pg/app-root
    docker export "$container" | tar xf - -C pg/app-root
    chmod 0755 pg/app-root
    docker rm -v "$container" >/dev/null
    trap - EXIT
    "$runtime" - "$bundle" "$lab/pg/app-root" > image-members <<'PY'
from pathlib import Path
import sys, zipfile
site, = Path(sys.argv[2]).glob("opt/app/.venv/lib/python*/site-packages")
with zipfile.ZipFile(next(Path(sys.argv[1]).glob("*.whl"))) as archive:
    names = [p for p in archive.namelist() if p.startswith("deceptionfield/") and not p.endswith("/")]
    assert names and all((site / p).read_bytes() == archive.read(p) for p in names)
    print(len(names))
PY
    openssl rand -hex 32 > webhook.key
    openssl req -new -newkey rsa:2048 -nodes -keyout receiver.key -out receiver.csr -subj /CN=receiver 2>/dev/null
    echo 'subjectAltName=IP:10.248.254.1' > receiver.ext
    openssl x509 -req -days 2 -CA ca.crt -CAkey ca.key -CAcreateserial -in receiver.csr -extfile receiver.ext -out receiver.crt 2>/dev/null
    mkdir -p pg/app-root/qa pg/app-root/dev
    cp "$here/ha_services_202.py" pg/app-root/qa/ha_services.py
    cp manager.key password ca.crt webhook.key pg/app-root/qa/
}
stage_service_node() {
    local n=$1
    local qa=pg/app-root/qa
    cp pg/lab/server.key pg/lab/server.crt "$qa/"
    cat > "$qa/manager.toml" <<EOF
hosts=["192.0.2.$n","127.0.0.1"]
secret_file="/qa/manager.key"
[postgres]
name="postgres"
host="192.0.2.$n"
port=5432
user="haqa"
password_file="/qa/password"
tls_ca_file="/qa/ca.crt"
[destination_profiles.vm-inbox]
type="signed-webhook"
sites=["vm-ha"]
url="https://10.248.254.1:19484/inbox"
private_ip="10.248.254.1"
key_file="/qa/webhook.key"
ca_file="/qa/ca.crt"
EOF
    chown -R 10001:10001 "$qa"
    chmod 0700 "$qa"
    chmod 0600 "$qa"/*
}
