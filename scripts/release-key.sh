#!/bin/sh
# The key that signs agent releases, and what it signs (keys/README.md). Agents take an update only when its checksum
# list is signed with a key built into them, so whoever takes a manager over cannot hand them a program of their own.
# The private key belongs on a stick in a drawer: never on GitHub, a manager or a computer that runs other things.
#
#   scripts/release-key.sh new KEY.pem     make a key, protected by a passphrase, and list its public half in the agent
#   scripts/release-key.sh sums VERSION    build the five agents from the last commit and write their checksums
#   scripts/release-key.sh sign KEY.pem    sign those checksums
#   scripts/release-key.sh check VERSION   whether the checksums are signed, and for VERSION
#   scripts/release-key.sh prove VERSION   the same, and that the last commit gives these very agents
#
# Needs openssl 3 and base64 (Git for Windows brings both) and, for sums and prove, Go 1.21 or later, or Docker.
set -eu
# The agents of a release named -hf carry -hotfix, which the installed ones can read (scripts/sign_release.py).
case "${1:-}:${2:-}" in sums:*-hf*|check:*-hf*|prove:*-hf*) set -- "$1" "$(printf '%s' "$2" | sed 's/-hf/-hotfix/')" ;; esac
ROOT=${DF_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
KEYS=$ROOT/agent/internal/update/release.keys
LIST=$ROOT/keys/agent-SHA256SUMS
GO_IMAGE=$(sed -n 's/^FROM --platform=$BUILDPLATFORM \(golang:[^ ]*\) AS agent.*/\1/p' "$ROOT/Dockerfile")
die() { echo "release-key: $*" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# An Ed25519 public key in DER is this header and the key's 32 bytes.
header='\060\052\060\005\006\003\053\145\160\003\041\000'
public() { openssl pkey -in "$1" -pubout -outform DER -out "$tmp/pub.der" && tail -c 32 "$tmp/pub.der" | base64; }

verify() {
  [ -s "$LIST" ] && [ -s "$LIST.sig" ] || die "keys/agent-SHA256SUMS or its signature is missing: run sums, then sign"
  grep -v '^#' "$KEYS" | tr -d '\r' | while read -r key; do
    [ -n "$key" ] || continue
    # shellcheck disable=SC2059 # The header is our own.
    { printf "$header"; printf '%s' "$key" | base64 -d; } > "$tmp/key.der"
    if openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/key.der" -rawin -in "$LIST" -sigfile "$LIST.sig" > /dev/null 2>&1; then
      echo yes; break
    fi
  done > "$tmp/verified"
  [ -s "$tmp/verified" ] || die "keys/agent-SHA256SUMS is not signed with a key in agent/internal/update/release.keys"
}

build() {  # VERSION OUT: the same commands as in the Dockerfile, in agent/.
  for t in windows/amd64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
    os=${t%/*}; arch=${t#*/}; ext=; if [ "$os" = windows ]; then ext=.exe; fi
    CGO_ENABLED=0 GOTOOLCHAIN=auto GOFLAGS=-buildvcs=false GOOS=$os GOARCH=$arch go build -trimpath \
      -ldflags "-s -w -X main.version=$1" -o "$2/deceptionfield-agent-$os-$arch$ext" ./cmd/deceptionfield-agent
  done
}

make_list() {  # VERSION: builds what is committed, and nothing else, and lists it in $tmp/list.
  git -C "$ROOT" -c core.autocrlf=false archive HEAD agent | tar -x -C "$tmp"
  mkdir "$tmp/out"
  if command -v go > /dev/null; then
    (cd "$tmp/agent" && build "$1" "$tmp/out")
  else
    { echo 'set -eu'; echo 'build() {'; sed -n '/^build() {/,/^}/p' "$0" | sed 1d; echo "build '$1' /out"; } > "$tmp/build.sh"
    host=$tmp; command -v cygpath > /dev/null && host=$(cygpath -m "$tmp")
    MSYS_NO_PATHCONV=1 docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOCACHE=/tmp/go -e GOPATH=/tmp/gopath \
      -v "$host/agent:/src:ro" -v "$host/out:/out" -v "$host/build.sh:/build.sh:ro" -w /src "$GO_IMAGE" sh /build.sh
  fi
  (cd "$tmp/out" && LC_ALL=C sha256sum deceptionfield-agent-* | sed 's/ \*/  /') > "$tmp/list"
}

case "${1:-}:$#" in
  new:2)
    [ ! -s "$2" ] || die "$2 exists already"
    umask 077
    openssl genpkey -algorithm ed25519 -aes256 -out "$2"
    echo "Once more, to read the public half:"
    key=$(public "$2") || { rm -f "$2"; die "no key was made"; }
    printf '%s\n' "$key" >> "$KEYS"
    echo "Made $2. Copy it to a second place offline, and keep its passphrase apart from it."
    echo "Its public half is now in agent/internal/update/release.keys: commit that file." ;;
  sums:2)
    make_list "$2"
    cp "$tmp/list" "$LIST"
    printf '%s\n' "$2" > "$ROOT/keys/agent-VERSION"
    rm -f "$LIST.sig"
    cat "$LIST" ;;
  sign:2)
    [ -s "$LIST" ] || die "no checksums yet: run sums VERSION first"
    echo "Signing the agents of $(cat "$ROOT/keys/agent-VERSION"):"; cat "$LIST"
    openssl pkeyutl -sign -inkey "$2" -rawin -in "$LIST" -out "$LIST.sig"
    verify
    echo "Signed. Commit keys/agent-SHA256SUMS, keys/agent-SHA256SUMS.sig and keys/agent-VERSION." ;;
  check:2)
    verify
    [ "$(tr -d '\r\n' < "$ROOT/keys/agent-VERSION")" = "$2" ] || die "the signed agents are $(cat "$ROOT/keys/agent-VERSION"), not $2"
    echo "The agents of $2 are signed." ;;
  prove:2)
    sh "$0" check "$2"
    make_list "$2"
    cmp -s "$tmp/list" "$LIST" || { diff "$tmp/list" "$LIST" >&2; die "the signed agents are not what this source gives: run sums and sign again"; }
    echo "They are what this source gives." ;;
  *) sed -n '2,13s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
