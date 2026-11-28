#!/bin/bash
# Prepare a fresh Debian 13 native web runtime from signed apt metadata and a verified wheel.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(dpkg --print-architecture) == amd64 && $# == 2 ]]
wheel=$(realpath "$1")
[[ $2 =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$2" "$wheel" | sha256sum --check --status
work=$(mktemp -d /tmp/df202-native-web.XXXXXXXX)
root=$work/root
mkdir -p "$work"/{archives/partial,lists/partial,empty} "$root"/{usr/lib,usr/bin,run,opt/df}
touch "$work/status"
cat >"$work/sources.list" <<'EOF'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://security.debian.org/debian-security trixie-security main
EOF
opts=(-o "Dir::State::status=$work/status" -o "Dir::State::lists=$work/lists"
      -o "Dir::Cache::archives=$work/archives" -o "Dir::Etc::sourcelist=$work/sources.list"
      -o "Dir::Etc::sourceparts=$work/empty" -o APT::Sandbox::User=root)
apt-get "${opts[@]}" update > "$work/update.log"
apt-get "${opts[@]}" -y --no-install-recommends --download-only install python3 python3-pydantic=2.10.6-2 python3-httpx=0.28.1-1 > "$work/download.log"
for dir in bin lib sbin; do ln -s "usr/$dir" "$root/$dir"; done
ln -s usr/lib64 "$root/lib64"
for deb in "$work"/archives/*.deb; do dpkg-deb -x "$deb" "$root"; done
(cd "$work/archives" && sha256sum *.deb) > "$work/package-sha256"
python3 - "$wheel" "$root" <<'PY'
import pathlib, sys, zipfile
dest = pathlib.Path(sys.argv[2]) / "usr/lib/python3/dist-packages/deceptionfield"
dest.mkdir()
with zipfile.ZipFile(sys.argv[1]) as archive:
    for name in ("__init__", "contracts", "sensor", "sensor_identity", "renderer"):
        (dest / (name + ".py")).write_bytes(archive.read("deceptionfield/" + name + ".py"))
PY
install -m 0444 "$(dirname "$(realpath "$0")")/web_session.py" "$root/opt/df/web_session.py"
chmod 755 "$root" "$root/usr" "$root/usr/lib" "$root/usr/bin" "$root/opt" "$root/opt/df" "$root/run" "$root/usr/lib/python3/dist-packages/deceptionfield"
chmod 444 "$root"/usr/lib/python3/dist-packages/deceptionfield/*.py
touch "$root/.df-native-web-disposable"
printf '%s\n' "$root"
