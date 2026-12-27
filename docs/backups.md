# Backups, install health and diagnostics

## Backups

The `backup` service (on the `postgres:16` image, `deploy/backup.sh`) writes one archive a day to `DF_HOME/backups`:

- `df-YYYYMMDDTHHMMSSZ.tar.gz`, holding `database.dump` (`pg_dump -Fc`), `manager/` (the manager's configuration and its secrets: `manager.key`, the database password, any key files) and `sensor/` (the bundled sensor's `sensor.key` and `sensor.toml`, whose credential the database holds; not its event queue). Each archive is mode 0600. Anyone with one can read everything the install holds: [encrypt them](#encrypt-them), and copy them off the host.
- `status.json`: when the last backup ran, whether it worked, its file and size, or its error.

**Settings, Health and backups** sets how many to keep (14 by default; older ones are deleted after each new one) and the hour, in UTC, at which the daily one runs (02:00 by default), shows the last backup and its error, lists the archives, and has **Back up now**: the service takes one within a minute.

From the host:

```sh
cd ~/deceptionfield
docker compose run --rm backup now          # one backup now
docker compose logs backup                  # what it did
```

### Encrypt them

A backup holds everything the install knows, so whoever takes one has it all. Give the manager a certificate and each new backup can be opened only with that certificate's private key: not by the manager, nor by whoever takes the manager over.

1. On your own computer, not on the manager (`openssl` comes with Linux, macOS and Git for Windows):

   ```sh
   openssl req -x509 -newkey rsa:4096 -sha256 -days 7300 -subj "/CN=deceptionfield backups" -keyout backup.key -out backup.pem
   ```

   It asks for a passphrase. Keep `backup.key` offline, in two places: **without it no encrypted backup can ever be opened**.
2. Paste the content of `backup.pem` into **Settings, Health and backups, Encrypt backups to this certificate**, and press **Back up now**. The new file ends in `.tar.gz.enc`. If it does not, `backup.sh` on this host is from an older release: [take the release's files](#upgrade). Install health reports a readable backup as a problem while a certificate is set.
3. Try a restore on another host. Then delete the older, readable `df-*.tar.gz` files, there and wherever you copied them: they are not encrypted afterwards.

A backup that cannot be encrypted is not written at all, and health says why. While one is being made, its content is readable for a moment in the backups folder on this host.

### Restore

1. Stop everything but the database: `docker compose stop manager public worker sensor ingress enrich-worker fetch-worker intel-worker ai-worker cloud-worker caddy tunnel` (the services you do not run are skipped).
2. Wait two minutes: the restore refuses while a service has reported in that time or holds a connection.
3. `docker compose run --rm backup restore df-20300101T020000Z.tar.gz`; for an encrypted one, with its key: `docker compose run --rm -v "$PWD/backup.key:/key:ro" backup restore df-20300101T020000Z.tar.gz.enc /key`. The database is replaced by the backup's (`pg_restore --clean`), and its password becomes the one in the backup's `manager/pg.pass`. The backup's `manager/` and `sensor/` are unpacked next to it in `backups/restore-.../`.
4. On the same host, these files have not changed and nothing else is needed. On a new host, install first, then copy that `manager/` over `DF_HOME/manager` and that `sensor/` over `DF_HOME/sensor` (as root; both belong to uid 10001) before starting anything: the services read the database password from `manager/`, and the bundled sensor's key must be the one the restored database knows. Agents on other hosts keep their own keys and need nothing.
5. `docker compose up -d`, then run `migrate` if the backup is from an older version.

Test a restore before you need it, on another host. This procedure was run end to end on a new host with the real installer.

A sensor whose key the manager refuses (HTTP 403) stops its decoys and logs it once: `docker compose logs sensor`.

## Updates

**Settings, Health and backups, Updates** says which version you run and whether a newer one is out, with the commands to get it; administrators also see its number beside the version in the header. **Hide until the next version** puts that notice away for you.

- Once a day the worker asks GitHub (`api.github.com`) for this project's releases. The request is the same from every install and names neither your version nor anything about you; GitHub sees the address it comes from. **Look now** asks within a minute.
- Release candidates are offered only to an install that runs one, whatever GitHub calls them. A development build is not compared.
- An install that cannot reach GitHub says when it last could, and nothing else changes.
- **No internet?** Put a copy of `https://api.github.com/repos/ahmadjehad2000/deceptionfield/releases` on a web server of your own, refresh it as you like, and give its address under **Where to look for new versions** (`updates.url`, or `[updates]` with `url` in `manager.toml`).
- The **build** beside the version is the commit the image was made from. Two builds of one version differ in it, and only in it: the daily look compares versions, so it does not announce a rebuilt one.
- Turn it off with **Look for new versions** (`updates.check`), or in `manager.toml` with `[updates]` and `check = false`.
- The console does not upgrade by itself: it would need control of Docker on the host, and so would whoever got into the console.

### Upgrade

Read what is new in the [changelog](../CHANGELOG.md). Then, with the release you upgrade to as `VERSION`:

```sh
cd ~/deceptionfield
VERSION=0.2.6-hotfix
docker compose run --rm backup now
FROM=https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v$VERSION
curl -fsSL -o install.sh "$FROM/install.sh"
DF_HOME="$PWD" DF_UPDATE_FILES=1 sh install.sh
sed -i "s/^DF_VERSION=.*/DF_VERSION=$VERSION/" .env
docker compose pull
docker compose run --rm manager --config /config/manager.toml migrate
docker compose up -d --force-recreate
```

- **The installer takes the deploy files over**: `compose.yaml`, `backup.sh`, `ingress.conf`, the `caddy/` folder and the SSH decoy's files are files on this host, not part of the image. On a finished install it does nothing else. With `DF_UPDATE_FILES=1` each file that differs is replaced and yours is kept as `FILE.old-DATE`; without it the new one is put beside yours as `FILE.new`, to compare. Changes of your own belong in `compose.override.yaml` ([Your own changes and the release's files](install.md#your-own-changes-and-the-releases-files)).
- **Do not leave them out.** With an old `backup.sh`, for example, a backup certificate changes nothing and backups stay readable. Install health says so.
- **`--force-recreate`** makes every service read the new files. Compose alone leaves a container running whose settings are the same, and the backup service would go on with the script it started with.
- No internet on this host: copy `install.sh` and the `deploy/` folder of the release's source there, side by side, and run `install.sh` from that folder, with `DF_HOME` set to this one.

Agents follow by themselves. From 0.2.3, read [Upgrading from 0.2.3](../CHANGELOG.md#upgrading-from-023) first: accounts need a second factor, and those agents are replaced once by hand.

## Install health

**Settings, Health and backups** shows, for MSSP admins:

| Part | From | A problem when |
|---|---|---|
| Services | each service's heartbeat, written at most once a minute | a service has not reported for three minutes, never reported, or runs another version than the manager (restart it). Optional services that never ran show as not started |
| Database | the migrations Django has not applied | any is pending: run `migrate` |
| Disks | free space of the volumes the manager sees (configuration, captures, samples, enrichment data, backups) | under 15% free (warning) or 5% (failure) |
| Delivery queue | deliveries due and not sent | the oldest has waited more than five minutes |
| Certificate | the last [reachability self-test](reachability.md#the-self-test) | it is not valid or expires within 14 days |
| Backups | `status.json` | the last one failed, is more than a day old, or none exists yet; or a [backup certificate](#encrypt-them) is set and the newest backup is not encrypted: made before the certificate (warning: press **Back up now**), or after it by an old `backup.sh` (failure: [take the release's files](#upgrade)) |

## Diagnostics

**Download diagnostics** gives a zip to attach to a support request: versions, the health above, every setting as the console shows it (a secret only as set or not, a section's entries by name only), counts of clients, sensors, observations and incidents, and the manager process's last 200 warnings and errors. No password, key or token is in it. Other services' logs are not: add `docker compose logs --since 24h` if asked. Every download is in the audit log.
