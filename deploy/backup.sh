#!/bin/sh
# The backup service (docs/backups.md): a daily backup of the database and of the manager's configuration and
# secrets, kept for Settings, Health and backups, "Backups to keep" days. It also takes one when the console asks
# ("Back up now"), and restores one: docker compose run --rm backup restore FILE.
# With a certificate in Settings ("Encrypt backups to this certificate") each backup is encrypted to it: only its
# private key, which is never on this host, opens it: docker compose run --rm -v "$PWD/backup.key:/key:ro" backup restore FILE /key
# Runs in the postgres:16 image; reads the database password from the compose secret.
set -eu
DIR=${DF_BACKUPS:-/backups}
MANAGER=${DF_MANAGER_DIR:-/data/manager}
# The bundled sensor's key and config: its credential is in the database, so a restore needs the key that matches.
SENSOR=${DF_SENSOR_DIR:-/data/sensor}
export PGHOST="${PGHOST:-postgres}" PGUSER="${PGUSER:-df}" PGDATABASE="${PGDATABASE:-deceptionfield}"
PGPASSWORD=${PGPASSWORD:-$(cat /run/secrets/db)}
export PGPASSWORD

sql() { psql -X -tAq -v ON_ERROR_STOP=1 -c "$1"; }

# A console setting (deceptionfield_setting holds JSON values), or the default when unset or not a number.
setting() {
  value=$(sql "SELECT value::text FROM deceptionfield_setting WHERE key = '$1'" 2>/dev/null | tr -dc '0-9') || value=
  echo "${value:-$2}"
}

json_escape() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g'; }

ENCRYPTED=false
write_status() {  # ok file bytes error
  umask 022
  printf '{"at": "%s", "ok": %s, "file": "%s", "bytes": %s, "error": "%s", "keep": %s, "encrypted": %s}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$(json_escape "$4")" "$(setting backups.keep 14)" "$ENCRYPTED" \
    > "$DIR/.status.json" && mv "$DIR/.status.json" "$DIR/status.json"
}

# Encrypts FILE to the certificate in Settings, as FILE.enc, and removes FILE. Never leaves a readable backup behind
# when it cannot: whoever set a certificate counts on it.
encrypt() {
  command -v openssl > /dev/null || { echo "openssl is missing in this image: the backup cannot be encrypted"; return 1; }
  printf '%s\n' "$CERTIFICATE" > "$work/certificate.pem"
  openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER -in "$1" -out "$1.enc" "$work/certificate.pem" 2>&1 ||
    { rm -f "$1.enc"; return 1; }
  rm -f "$1"
}

backup() {
  rm -rf "$DIR"/.work-* "$DIR"/.df-*  # What an interrupted one left, readable.
  CERTIFICATE=$(sql "SELECT value #>> '{}' FROM deceptionfield_setting WHERE key = 'backups.certificate'") ||
    { write_status false "" 0 "the settings could not be read"; return 1; }
  ENCRYPTED=false; [ -z "$CERTIFICATE" ] || ENCRYPTED=true
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  work="$DIR/.work-$stamp"
  name="df-$stamp.tar.gz"
  umask 077
  mkdir -p "$work"
  sensor_files=
  for f in sensor.key sensor.toml; do
    [ -f "$SENSOR/$f" ] && sensor_files="$sensor_files $(basename "$SENSOR")/$f"
  done
  # shellcheck disable=SC2086 # sensor_files: our own words, split on purpose
  if err=$(pg_dump -Fc -f "$work/database.dump" 2>&1) &&
     err=$(tar -czf "$DIR/.$name" -C "$work" database.dump -C "$(dirname "$MANAGER")" "$(basename "$MANAGER")" \
           ${sensor_files:+-C "$(dirname "$SENSOR")"} $sensor_files 2>&1) &&
     { [ "$ENCRYPTED" = false ] || err=$(encrypt "$DIR/.$name"); }; then
    [ "$ENCRYPTED" = false ] || name="$name.enc"
    mv "$DIR/.$name" "$DIR/$name"
    rm -rf "$work"
    bytes=$(wc -c < "$DIR/$name" | tr -d ' ')
    write_status true "$name" "$bytes" ""
    keep=$(setting backups.keep 14)
    # Oldest first: everything but the newest $keep goes.
    total=0
    for old in "$DIR"/df-*.tar.gz*; do [ -e "$old" ] && total=$((total + 1)); done
    extra=$((total - keep))
    for old in "$DIR"/df-*.tar.gz*; do  # The glob sorts by name, so by time: the oldest go first.
      [ "$extra" -gt 0 ] || break
      rm -f "$old"
      extra=$((extra - 1))
    done
    echo "backup: wrote $name ($bytes bytes), keeping $keep"
    return 0
  fi
  rm -rf "$work" "$DIR/.$name" "$DIR/.$name.enc"
  write_status false "" 0 "$err"
  echo "backup: FAILED: $err" >&2
  return 1
}

restore() {
  file=$1
  case $file in /*) ;; *) file="$DIR/$file" ;; esac
  [ -f "$file" ] || { echo "restore: no such backup: $file" >&2; exit 1; }
  case $file in *.enc) [ -r "${2:-}" ] || {
    echo "restore: $file is encrypted. Give the private key of its certificate:" >&2
    echo "  docker compose run --rm -v \"\$PWD/backup.key:/key:ro\" backup restore $(basename "$file") /key" >&2; exit 1; } ;;
  esac
  others=$(sql "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
  # A service between two queries holds no connection: its heartbeat (one a minute) says it still runs.
  alive=$(sql "SELECT string_agg(service, ', ') FROM deceptionfield_heartbeat WHERE at > now() - interval '2 minutes'" 2>/dev/null) || alive=
  if [ "${others:-1}" != 0 ] || [ -n "$alive" ]; then
    echo "restore: the stack is running (${alive:-$others connections}). Stop everything but postgres, wait two minutes, then run this again:" >&2
    echo "  docker compose stop manager public worker sensor ingress enrich-worker fetch-worker intel-worker ai-worker cloud-worker caddy tunnel" >&2
    exit 1
  fi
  out="$DIR/restore-$(date -u +%Y%m%dT%H%M%SZ)"
  umask 077
  mkdir -p "$out"
  case $file in
    *.enc)
      openssl cms -decrypt -binary -inform DER -in "$file" -inkey "$2" -out "$out/backup.tar.gz" ||
        { rm -rf "$out"; echo "restore: that key does not open $(basename "$file")" >&2; exit 1; }
      tar -xzf "$out/backup.tar.gz" -C "$out"
      rm -f "$out/backup.tar.gz" ;;
    *) tar -xzf "$file" -C "$out" ;;
  esac
  pg_restore --clean --if-exists --no-owner -d "$PGDATABASE" "$out/database.dump"
  rm -f "$out/database.dump"
  # The backup's manager/ holds the password its install used (pg.pass). On a new host the database was made with
  # the new install's: give the role the backup's, so the manager/ copied over DF_HOME/manager works whole (VER-003).
  saved="$out/$(basename "$MANAGER")/pg.pass"
  if [ -s "$saved" ] && [ "$(cat "$saved")" != "$PGPASSWORD" ]; then
    printf '%s\n' "ALTER ROLE \"$PGUSER\" PASSWORD :'pw';" | psql -X -q -v ON_ERROR_STOP=1 -v pw="$(cat "$saved")"
    echo "restore: the database password is now the backup's (its manager/pg.pass)."
    echo "Copy the backup's manager/ over DF_HOME/manager before starting anything: the services read the password there."
  fi
  echo "restore: the database is back as of $(basename "$file")."
  echo "The manager's configuration and secrets of that backup are in $out/$(basename "$MANAGER") on the host's backups folder,"
  echo "and the bundled sensor's key in $out/$(basename "$SENSOR") (backups from 0.2.4rc2 on)."
  echo "If they differ from DF_HOME/manager and DF_HOME/sensor (for example on a new host), copy them there, then: docker compose up -d"
}

# Polls the console's "Back up now" requests; marks each done with the backup's result.
requested() {
  id=$(sql "SELECT id FROM deceptionfield_backuprequest WHERE done IS NULL ORDER BY id LIMIT 1" 2>/dev/null) || id=
  [ -n "$id" ] || return 1
  if backup; then ok=true; else ok=false; fi
  sql "UPDATE deceptionfield_backuprequest SET done = now(), ok = $ok WHERE id = $id" >/dev/null || true
  return 0
}

# One pass: a requested backup, then today's scheduled one if its hour has come and it is not there yet.
tick() {
  requested || true
  hour=$(setting backups.hour 2)
  today=$(date -u +%Y%m%d)
  if [ "$(date -u +%H | sed 's/^0//')" -ge "$hour" ] && ! ls "$DIR"/df-"$today"T*.tar.gz* >/dev/null 2>&1; then
    backup || true
  fi
}

loop() {
  mkdir -p "$DIR"
  echo "backup: daily into $DIR"
  while :; do
    tick
    sleep 60
  done
}

case ${1:-loop} in
  loop) loop ;;
  now) mkdir -p "$DIR"; backup ;;
  once) mkdir -p "$DIR"; tick ;;
  restore) [ $# -eq 2 ] || [ $# -eq 3 ] || { echo "usage: restore FILE [KEY] (a df-*.tar.gz in the backups folder; the key of an encrypted one)" >&2; exit 2; }; restore "$2" "${3:-}" ;;
  *) echo "usage: backup.sh [loop|now|once|restore FILE [KEY]]" >&2; exit 2 ;;
esac
