#!/usr/bin/env bash
# Run as root inside a fresh private network namespace (e.g. systemd-run -p PrivateNetwork=yes).
# Pre-stage exactly one cached Debian linux-image-*-cloud-amd64 .deb in a freshly created
# /var/lib/private/df202-havm.* directory. Requires /dev/kvm, QEMU, Docker, iproute2,
# OpenSSL, cpio, e2fsprogs, dpkg, and an installed offline verifier/manager environment.
# The five positional arguments retain the database-only exercise. A sixth, exact local
# manager image enables guest-contained services and the commit-before-ACK exercise.
# Only result.json is designed for export. Keep the private lab's credentials and disks local.
set -euo pipefail
umask 077
[[ ( $# == 5 || $# == 6 ) && $(id -u) == 0 ]] || { echo "usage: $0 LAB-DIR kernel-package-version pg-image-digest manager-python signed-bundle [manager-image]" >&2; exit 2; }
lab=$(realpath -e "$1")
version=$2
image=$3
runtime=$(realpath -s "$4")
bundle=$(realpath -e "$5")
here=$(dirname "$(realpath "$0")")
[[ "$lab" == /var/lib/private/df202-havm.* && "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
app_image=${6:-}
program=ha_guests_202.py
memory=512
cd "$lab"
[[ ! -e node2.disk && ! -e node3.disk ]] || { echo "Specify a fresh VM lab"; exit 2; }
shopt -s nullglob
packages=(linux-image*.deb)
[[ ${#packages[@]} == 1 && $(dpkg-deb -f "${packages[0]}" Version) == "$version" ]]
expected=$(apt-cache show "$(dpkg-deb -f "${packages[0]}" Package)=$version" | awk '/^SHA256:/ {print $2; exit}')
[[ $(sha256sum "${packages[0]}" | cut -d' ' -f1) == "$expected" ]]
[[ ! -e pg && ! -e kernel ]]
dpkg-deb -x "${packages[0]}" kernel
docker image inspect "$image" --format '{{.Id}}' > pg-image
[[ $(cat pg-image) == "$image" ]]
container=$(docker create --network none "$image")
trap 'docker rm -v "$container" >/dev/null' EXIT
mkdir pg
docker export "$container" | tar xf - -C pg
docker rm -v "$container" >/dev/null
trap - EXIT
(cd "$bundle"; openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig; sha256sum -c SHA256SUMS)
[[ $(openssl pkey -pubin -in "$bundle/release.pub" -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1) == 7421c713edda18b2f1d235c45c3fcfa109a56f941824e5af888fdb5f6f96588f ]]
"$runtime" - "$bundle" <<'PY'
import deceptionfield,sys,zipfile
from pathlib import Path
root=Path(deceptionfield.__file__).resolve().parent.parent
with zipfile.ZipFile(next(Path(sys.argv[1]).glob("*.whl"))) as z:
    members=[p for p in z.namelist() if p.startswith("deceptionfield/") and not p.endswith("/")]
    assert members and all((root/p).read_bytes()==z.read(p) for p in members)
    print("Installed wheel members matched:",len(members))
PY
kdir=$(echo kernel/usr/lib/modules/*)
kernel=$(echo "$lab"/kernel/boot/vmlinuz-*)
mkdir -p boot/{bin,lib,proc,sys,dev,new,modules}
cp pg/bin/busybox boot/bin/
cp -L pg/lib/ld-musl-x86_64.so.1 boot/lib/
for mod in virtio_blk failover net_failover virtio_net; do
    file=$(find "$kdir/kernel" -name "$mod.ko.xz")
    xz -dc "$file" > "boot/modules/$mod.ko"
done
cat > boot/init <<'BOOT'
#!/bin/busybox sh
set -eu
bb=/bin/busybox
$bb mount -t devtmpfs dev /dev
$bb mount -t proc proc /proc
$bb mount -t sysfs sys /sys
for mod in virtio_blk failover net_failover virtio_net; do $bb insmod "/modules/$mod.ko"; done
for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; $bb sleep 1; done
$bb mount -t ext4 /dev/vda /new
for f in dev proc sys; do $bb mount --move "/$f" "/new/$f"; done
exec $bb switch_root /new /ha-init
BOOT
chmod 0755 boot/init
(cd boot; find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$lab/boot.gz")
mkdir -p pg/{dev,sys,proc,run,lab,db}
openssl rand -hex 32 > password
openssl rand -hex 32 > manager.key
openssl req -new -x509 -nodes -newkey rsa:2048 -keyout ca.key -out ca.crt -days 2 -subj /CN=df202-vm-test-ca 2>/dev/null
cp ca.crt password pg/lab/
if [[ -n "$app_image" ]]; then
    source "$here/ha_services_202.sh"
    prepare_services
    program=ha_services_202.py
    memory=768
fi
cat > pg/ha-init <<'GUEST'
#!/bin/sh
set -eu
exec >/dev/console 2>&1
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin:/usr/sbin
mount -t tmpfs tmpfs /tmp
chmod 1777 /tmp
n=$(cat /lab/node)
hostname "df202-node$n"
ip link set lo up
ip link set eth0 up
ip addr add "192.0.2.$n/24" dev eth0
echo "guest-boot $(cat /proc/sys/kernel/random/boot_id) node $n"
chown -R postgres:postgres /lab /db
chmod 0700 /db
chmod 0600 /lab/password /lab/server.key
if [ -e /app-root/qa/ha_services.py ]; then
    ip addr add "10.248.254.$n/24" dev eth0
    mount -t tmpfs -o size=16m,mode=1777 tmpfs /app-root/tmp
    mount -t tmpfs -o size=1m tmpfs /app-root/dev
    mknod -m 666 /app-root/dev/null c 1 3
    chroot /app-root /opt/app/.venv/bin/python /qa/ha_services.py guest "$n" &
fi
cd /db
runpg() { su-exec postgres "$@"; }
if [ "$n" = 2 ]; then
    runpg initdb -D /db/main -U haqa --pwfile=/lab/password --auth-host=scram-sha-256 --auth-local=scram-sha-256 --no-locale --encoding=UTF8 >/dev/null
    printf 'hostssl replication haqa 192.0.2.3/32 scram-sha-256\n' >> /db/main/pg_hba.conf
    printf 'hostssl postgres haqa 192.0.2.1/32 scram-sha-256\n' >> /db/main/pg_hba.conf
    if [ -e /app-root/qa/ha_services.py ]; then
        printf 'hostssl postgres haqa 192.0.2.2/32 scram-sha-256\nhostssl postgres haqa 192.0.2.3/32 scram-sha-256\n' >> /db/main/pg_hba.conf
    fi
    cat >> /db/main/postgresql.conf <<'CONF'
listen_addresses = '*'
ssl = on
ssl_cert_file = '/lab/server.crt'
ssl_key_file = '/lab/server.key'
ssl_min_protocol_version = 'TLSv1.3'
unix_socket_directories = '/tmp'
CONF
else
    export PGPASSWORD=$(cat /lab/password)
    dsn='host=192.0.2.2 port=5432 user=haqa sslmode=verify-full sslrootcert=/lab/ca.crt application_name=df202_vm_standby'
    until runpg pg_isready -d "$dsn" -t 1; do sleep 1; done
    runpg pg_basebackup -D /db/main -X stream -c fast -d "$dsn"
    touch /db/main/standby.signal
    chown postgres:postgres /db/main/standby.signal
    printf '*:5432:*:haqa:%s\n' "$PGPASSWORD" > /lab/pgpass
    chown postgres:postgres /lab/pgpass
    chmod 0600 /lab/pgpass
    printf "primary_conninfo = '%s passfile=/lab/pgpass'\n" "$dsn" >> /db/main/postgresql.auto.conf
    unset PGPASSWORD
fi
exec su-exec postgres postgres -D /db/main
GUEST
chmod 0755 pg/ha-init
for n in 2 3; do
    echo "$n" > pg/lab/node
    openssl req -new -newkey rsa:2048 -nodes -keyout pg/lab/server.key -out server.csr -subj "/CN=node$n" 2>/dev/null
    echo "subjectAltName=IP:192.0.2.$n" > ext
    openssl x509 -req -days 2 -CA ca.crt -CAkey ca.key -CAcreateserial -in server.csr -extfile ext -out pg/lab/server.crt 2>/dev/null
    if [[ -n "$app_image" ]]; then stage_service_node "$n"; fi
    truncate -s 1000M "node$n.disk"
    mkfs.ext4 -q -F -d pg "node$n.disk"
    cat > "manager$n.toml" <<EOF
secret_file="manager.key"
[postgres]
name="postgres"
host="192.0.2.$n"
port=5432
user="haqa"
password_file="password"
tls_ca_file="ca.crt"
[destinations.archive]
type="ndjson"
path="$lab/delivered.ndjson"
EOF
done
# The caller supplies an empty network namespace. Refuse the host network.
[[ $(ls /sys/class/net) == lo ]]
ip link set lo up
ip link add df202br type bridge
ip link set df202br up
ip addr add 192.0.2.1/24 dev df202br
if [[ -n "$app_image" ]]; then ip addr add 10.248.254.1/24 dev df202br; fi
for n in 2 3; do
    ip tuntap add "vmtap$n" mode tap
    ip link set "vmtap$n" master df202br
    ip link set "vmtap$n" up
done
cleanup() {
    for pid in "${guests[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
}
guests=()
trap cleanup EXIT
for n in 2 3; do
    qemu-system-x86_64 -name "df202-ha-$n" -no-user-config -nodefaults -no-reboot -machine accel=kvm -cpu host \
        -smp 1 -m "$memory" -display none -serial "file:$lab/node$n.log" -monitor none -qmp "unix:$lab/node$n.qmp,server=on,wait=off" \
        -kernel "$kernel" -initrd "$lab/boot.gz" -append "console=ttyS0 rdinit=/init panic=1" \
        -drive "file=$lab/node$n.disk,if=virtio,format=raw,cache=none" \
        -netdev "tap,id=nic,ifname=vmtap$n,script=no,downscript=no" -device "virtio-net-pci,netdev=nic,mac=52:54:00:df:02:0$n" &
    guests+=("$!")
done
"$runtime" "$here/$program" "$lab" "$bundle" "${guests[0]}" "${guests[1]}"
