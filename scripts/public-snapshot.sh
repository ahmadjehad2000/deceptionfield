#!/usr/bin/env bash
# Build a fresh, single-commit public snapshot of this repo into OUT_DIR.
# Usage: scripts/public-snapshot.sh OUT_DIR
# Never pushes. Pushing the result is a manual owner step.
set -euo pipefail

# Ignore any git context inherited from the caller (hooks, worktrees, CI).
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT

if [ "$#" -ne 1 ]; then
  echo "usage: $0 OUT_DIR" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
allowlist="$here/public-allowlist.txt"

if [ -e "$1" ] && [ -n "$(ls -A "$1" 2>/dev/null)" ]; then
  echo "error: OUT_DIR '$1' exists and is not empty" >&2
  exit 1
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)

paths=()
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  case "$line" in '' | '#'*) continue ;; esac
  paths+=("$line")
done <"$allowlist"

if [ -n "$(git -C "$repo" status --porcelain)" ]; then
  echo "warning: working tree is dirty; only committed HEAD is exported" >&2
fi

# 1. Export only allowlisted paths from the committed tree.
git -C "$repo" archive HEAD -- "${paths[@]}" | tar -x -C "$out"

# 2. Secret scan. Use a local gitleaks, else Docker; never skip.
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks dir "$out" --no-banner
elif command -v docker >/dev/null 2>&1; then
  mount=$out
  if command -v cygpath >/dev/null 2>&1; then
    mount=$(cygpath -w "$out")
  fi
  MSYS_NO_PATHCONV=1 docker run --rm -v "$mount:/scan:ro" \
    zricethezav/gitleaks:v8.30.0 dir /scan --no-banner
else
  echo "error: neither gitleaks nor docker is available; cannot scan for secrets" >&2
  exit 1
fi

# 3. Deny check: case-insensitive, reads binaries, separators space/hyphen/underscore.
# Needles are split so this file does not match itself. grep exits 1 for "no match" (clean),
# 0 for a hit, and anything else for an error: errors must fail the build, not pass it.
rc=0
grep -railE -e 'medical[ _-]?c''ircles' -e 'decei''ption' "$out" || rc=$?
case $rc in
  1) ;;
  0)
    echo "error: deny-listed text found in the snapshot (files listed above)" >&2
    exit 1
    ;;
  *)
    echo "error: deny check could not run (grep exited $rc)" >&2
    exit 1
    ;;
esac

# 4. Single neutral-author commit, isolated from local and global git config.
name='deceptionfield maintainers'
email='maintainers@users.noreply.github.com'
stamp="@$(git -C "$repo" log -1 --format=%ct HEAD) +0000"
list="$out.files.$$"
(cd "$out" && find . -type f | LC_ALL=C sort | sed 's|^\./||') >"$list"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=$name GIT_AUTHOR_EMAIL=$email GIT_AUTHOR_DATE=$stamp
export GIT_COMMITTER_NAME=$name GIT_COMMITTER_EMAIL=$email GIT_COMMITTER_DATE=$stamp
git -C "$out" init -q -b main --template=
git -C "$out" add -A -f
# A filesystem without an executable bit (Windows) loses it in the export: restore it from the source index.
git -C "$repo" ls-files -s -- "${paths[@]}" | while read -r mode _ _ file; do
  if [ "$mode" = 100755 ] && [ -f "$out/$file" ]; then
    git -C "$out" update-index --chmod=+x -- "$file"
  fi
done
git -C "$out" -c commit.gpgsign=false -c core.hooksPath=/dev/null \
  commit -q -m "deceptionfield $(sed -n 's/^version = "\([^"]*\)".*/\1/p' "$out/pyproject.toml" | tr -d '\r')"
if ! git -C "$out" ls-files | LC_ALL=C sort | diff - "$list" >/dev/null; then
  rm -f "$list"
  echo "error: committed files differ from the scanned files" >&2
  exit 1
fi
rm -f "$list"
echo "snapshot ready in $out (not pushed)"
