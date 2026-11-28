#!/usr/bin/env bash
# Download signed Debian packages into an isolated disposable root without host installation.
set -euo pipefail
umask 077
[[ $(dpkg --print-architecture) == amd64 && $(id -u) == 0 ]] || { echo "Requires Debian amd64 root" >&2; exit 2; }
case "${1:-}" in
    smb) version='2:4.22.11+dfsg-0+deb13u1'
         packages=("samba=$version" "samba-vfs-modules=$version" "smbclient=$version" coreutils dash passwd libc-bin) ;;
    ssh) packages=(python3-minimal python3-paramiko=3.5.1-3) ;;
    *) echo "Pass smb or ssh" >&2; exit 2 ;;
esac
work=$(mktemp -d "/tmp/df202-$1.XXXXXXXX")
root=$work/root
mkdir -p "$work"/{archives/partial,lists/partial,empty} "$root"
touch "$work/status"
cat >"$work/sources.list" <<'EOF'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://security.debian.org/debian-security trixie-security main
EOF
opts=(-o Debug::NoLocking=1 -o Dir::Etc::sourcelist="$work/sources.list" -o Dir::Etc::sourceparts="$work/empty"
      -o Dir::State::status="$work/status" -o Dir::State::lists="$work/lists" -o Dir::State::extended_states="$work/extended"
      -o Dir::Etc::parts="$work/empty" -o Dir::Etc::main=/dev/null -o Dir::Cache::archives="$work/archives")
apt-get "${opts[@]}" update >"$work/apt-update.log"
apt-get -y --download-only --no-install-recommends "${opts[@]}" install "${packages[@]}" >"$work/apt-download.log"
mkdir -p "$root"/{usr/lib,usr/bin,usr/sbin,etc/samba,var/lib/samba,var/log/samba,var/cache/samba,run,tmp,dev,proc,shares/records}
for dir in lib bin sbin; do ln -s "usr/$dir" "$root/$dir"; done
ln -s usr/lib64 "$root/lib64"
for archive in "$work"/archives/*.deb; do dpkg-deb -x "$archive" "$root"; done
if [[ $1 == smb ]]; then
cp "$root/usr/share/base-passwd/passwd.master" "$root/etc/passwd"
cp "$root/usr/share/base-passwd/group.master" "$root/etc/group"
printf '%s\n' 'records:x:1601:1601:Synthetic reader:/nonexistent:/bin/false' >>"$root/etc/passwd"
printf '%s\n' 'records:x:1601:' >>"$root/etc/group"
printf '%s\n' '127.0.0.1 localhost files-archive' >"$root/etc/hosts"
printf '%s\n' 'passwd: files' 'group: files' 'hosts: files' >"$root/etc/nsswitch.conf"
chmod 0755 "$root" "$root/shares" "$root/shares/records"
else
    mkdir -p "$root/opt/df"
    chmod 0755 "$root" "$root/usr" "$root/usr/bin" "$root/usr/lib" "$root/opt" "$root/opt/df" "$root/etc"
fi
chmod 1777 "$root/tmp"
touch "$root/.df-$1-disposable"
(cd "$work/archives" && sha256sum *.deb) >"$work/package-sha256"
printf '%s\n' "$root"
