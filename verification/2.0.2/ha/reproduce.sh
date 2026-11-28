#!/usr/bin/env bash
# Run on a disposable Linux KVM host with only the specified test images.
set -euo pipefail
umask 077
[[ $(id -u) = 0 && $# = 3 ]] || {
    echo "usage: $0 SIGNED_BUNDLE CACHED_DEBIAN_KERNEL_DEB INSTALLED_MANAGER_PYTHON" >&2; exit 2
}
bundle=$(realpath -e "$1")
kernel_deb=$(realpath -e "$2")
runtime=$(realpath -s "$3")
here=$(dirname "$(realpath -e "$0")")
[[ -x "$runtime" && -c /dev/kvm && $(dpkg-deb -f "$kernel_deb" Version) = 6.12.117-1 ]]
wheel_sha=55aa91222bf9f9819de8a990d4be54b4e76dc798b49734b6e87853da79600338
sdist_sha=23fd378151745d0f681f388ed9dfcb93042ed05dfacdb517565f43bb3c2eb615
manager_tag=df202-img-manager:df202-img-1795881140-1167931
manager_image=sha256:6f7ee3c9573cb47d4ae63b09028aa364f424e16f80251a339b8c7d8f5230a3b9
db_image=sha256:8b6b33a56854f2cd374c2ceec8b9b9c65d70529b54797ced5488102ea4ee65f6
pinned_key=7421c713edda18b2f1d235c45c3fcfa109a56f941824e5af888fdb5f6f96588f
[[ $(openssl pkey -pubin -in "$bundle/release.pub" -outform DER | tail -c32 | sha256sum | cut -d' ' -f1) = "$pinned_key" ]]
(cd "$bundle"; openssl pkeyutl -verify -rawin -pubin -inkey release.pub -in SHA256SUMS -sigfile SHA256SUMS.sig; sha256sum -c SHA256SUMS)
[[ $(sha256sum "$bundle/deceptionfield-2.0.2-py3-none-any.whl" | cut -d' ' -f1) = "$wheel_sha" ]]
[[ $(sha256sum "$bundle/deceptionfield-2.0.2.tar.gz" | cut -d' ' -f1) = "$sdist_sha" ]]
[[ $(docker image inspect "$manager_tag" --format '{{.Id}}') = "$manager_image" ]]
[[ $(docker image inspect "$db_image" --format '{{.Id}}') = "$db_image" ]]
lab=$(mktemp -d /var/lib/private/df202-havm.XXXXXXXX)
mkdir "$lab/harness"
cp "$kernel_deb" "$lab/"
tar -xzf "$bundle/deceptionfield-2.0.2.tar.gz" -C "$lab/harness" --strip-components=2 --wildcards \
    'deceptionfield-2.0.2/qualification/ha_*.py' 'deceptionfield-2.0.2/qualification/ha_*.sh'
(cd "$lab/harness"; patch --batch --forward -p1 < "$here/public-image-bindings.patch")
unit="df202-ossha-$(basename "$lab" | cut -d. -f2)"
echo "Private lab $lab. Qualification service $unit."
systemd-run --quiet --wait --pipe --collect --unit="$unit" --service-type=exec \
    -p PrivateNetwork=yes -p MemoryMax=2400M -p TasksMax=128 --working-directory "$lab" \
    bash "$lab/harness/ha_guests_202.sh" "$lab" 6.12.117-1 "$db_image" "$runtime" "$bundle" "$manager_tag"
printf 'Sanitized raw result: %s/result.json\n' "$lab"
