# Changelog

## 0.2.8-hf

Five faults found while using 0.2.8. The database does not change.

- **The note in a decoy names an address that answers.** With decoys on addresses of their own it said `127.0.0.1`, where the other decoy does not listen ([trails](docs/trails.md)).
- **Monthly client reports are made again.** Since 0.2.5 no report was made for a client whose decoys had been touched: it stood at *rendering* and was tried every five minutes.
- **A closed incident stays closed** when the count of a bait file's further openings arrives a minute later.
- **Wazuh reads the line that a machine writes itself.** The rules for it never matched in a running Wazuh. They do now, with a decoder that comes along ([docs](docs/wazuh.md#without-the-manager)).
- **Wazuh hears that an AI agent attacks.** The line of a hit says `behind`, and rule 110806 (110807 for a stolen password or a bait account) raises an alert once for an incident that is very likely an AI agent's ([docs](docs/wazuh.md)).

### Upgrading from 0.2.8

1. Back up: `docker compose run --rm backup now`. Set `DF_VERSION=0.2.8-hf`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d --force-recreate`. There is no new migration: `migrate` finds nothing to do.
2. Reports that stood at *rendering* are made a few minutes later. **Where report email is set up for a client, such a report is sent when it is made.** Its coverage part describes the day it is made, not the end of the month.
3. Agents update themselves, a few first and the others a day later. They say **0.2.8-hotfix**: it is the same release. Only with the new agent is the count of openings dated rightly.
4. **With Wazuh**: copy the new rules **and** the new decoder to the Wazuh manager and restart it ([docs](docs/wazuh.md)).

**Rolling back**: set `DF_VERSION=0.2.8` and run `docker compose up -d --force-recreate`; the database and the agents can stay.

## 0.2.8

Decoys for attackers that are AI agents. Programs such as ARTEX let AI models plan and run a whole attack, and the FBI warned in November of break-ins in under three hours. Such an attacker has the weakness a person has: it uses what it reads. So the decoys now give it something to read, notice when it is used, and say who it was ([docs](docs/ai-attackers.md)).

### Trails

- **What lies in one decoy leads to the next**: a note, a script, a row of settings names another decoy of the same site, with a password that exists nowhere else. Whoever uses it has read and understood it, and the alert says in which decoy ([docs](docs/trails.md)).
- **SSH decoys open to such a password**, into the shell the Telnet decoy has, where nothing runs. Everybody else is refused as before.
- On for new clients, **off for those you have** until you switch it on.

### Who is behind it

- **Each incident says whether an AI agent attacks**, and why: it used what it read, how fast, under which name, and how it typed. In the console, the API and the notices, with a filter for the list ([docs](docs/ai-attackers.md#the-verdict)).
- It is a help and not a proof, and no alarm hangs on it. *Very likely* raises an incident to high.
- A playbook pack, **Attack by an AI agent**: cut it off first, look into it afterwards.

### Keep it busy

- **An intranet without an end** behind your web decoys, for a program that reads everything. Off until you switch it on for a client ([docs](docs/ai-attackers.md#the-intranet-without-an-end)).

### Decoys that hold up to being checked

- **What a visitor did is there when they come back.** A model pulled from the Ollama decoy is in its list, a table made in the MySQL decoy has its rows, a container started in the Docker decoy runs. Until now a second look gave the decoy away ([docs](docs/fingerprinting.md#what-was-done-stays-done)).
- **What moves on a real server moves**: memory, load, uptime, logs. They stood still for a whole session.
- **nmap sees what the decoy claims to be.** The Telnet decoy said Linux and greeted as a Cisco router. The web decoy named no server and wrote one and the same page for every error, on every install: it is the nginx, Apache or IIS of its host now, down to the error pages. Ollama, Docker, Kubernetes, PostgreSQL and MongoDB answer nonsense as the originals do.
- **No decoy opens to a nonsense password.** With research capture, Telnet, FTP, POP3 and PostgreSQL let anybody in with anything. Now they take the passwords that attackers do try, and planted ones.

### Upgrading from 0.2.7

1. Back up: `docker compose run --rm backup now`. Set `DF_VERSION=0.2.8`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d --force-recreate`. One migration adds columns and changes no data. **Do not leave out `migrate`**: without it the manager answers every agent with an error until you run it. Hits wait on the agents meanwhile, and arrive afterwards.
2. Agents update themselves, a few first and the others a day later. Their decoys keep their names, keys and contents.
3. **Trails are off for the clients you have.** Switch them on under the client's Settings, *When somebody gets into a decoy*. Their SSH decoys let nobody in until then.
4. **Your web decoys look different**: they name a server, and their error pages are that server's. The pages you wrote yourself stay as they are. A tool fingerprint of a Telnet client changes too, so a campaign by that alone starts anew.
5. **With research capture you will see fewer sessions from random passwords** and more refused sign-ins. Both are reported as before.
6. A notice has one more field, `driver`. A receiver that refuses unknown fields has to learn it.

**Rolling back**: set `DF_VERSION=0.2.7` and run `docker compose up -d --force-recreate`; the database can stay as it is. Agents can stay. Hits on an HTTPS decoy or on the endless intranet that still wait on an agent at that moment may be refused by 0.2.7, and are then counted as lost.

## 0.2.7

Limits that hold when one part is taken over. Until now much depended on no part ever falling to an intruder: a decoy, an agent's credential, an admin's account, the manager. This release asks of each what somebody could do with it, and takes away what it does not need.

### A decoy

- **Corrected: under the Linux service we install, the decoys kept the agent's rights.** Since 0.2.5-hotfix they were to run in a process without any. Our service file forbade one call that this needs (`chroot`), so they ran inside the agent, within the limits of the service. The agent's page said so in one line among many; our documentation said otherwise. It is right now, tested under a real systemd, and an agent that cannot do it is listed as a problem. **It takes `service install` once on every Linux host** (step 3 below). Windows, macOS and agents run without that service were not affected.
- **A stuck decoy process is ended and replaced** under that service too: the agent had no right to end it.
- **A decoy somebody takes over opens no connection into your network** (Linux). The kernel refuses its process every new socket; it only answers whoever came to it. Every kind of decoy answers as before. What remains: one that speaks UDP can send packets from its own port ([docs](docs/agent.md#the-decoys-own-process)).
- **It cannot put the agent out of action.** One hit of 17 MB from a decoy in an intruder's hands, and the agent never started again. What a decoy's process says now has a size, the queue on the disk too, and a fuzz test plays the hostile decoy.

### A machine and its owner

- **The owner of a machine sets limits that no manager can lift**: on which ports decoys may listen, no packet capture, no passwords leaving the machine, no web page that the manager wrote ([docs](docs/agent.md#what-this-machine-allows)).
- **Each hit can be written on the machine too**, in its own log or to a syslog server, past the manager. So can the news that a manager took decoys away. Without any password. Rules for Wazuh come along ([docs](docs/agent.md#the-machines-own-log-of-hits)).
- **An agent that stands still is ended and started again** after 30 seconds, so that nobody who opens a bait file waits for it for ever ([docs](docs/agent.md#the-linux-service)).
- **Enrolling again with `--force` keeps what the owner chose.** It forgot `"reach": false` and `"apart": false`.
- **Only your own certificate authority**, if you say so: `--ca-only` ([docs](docs/agent.md#a-private-certificate-authority)).

### An agent's credential

- **A credential used in two places is noticed**, from its first use elsewhere, and said at once ([docs](docs/agent.md#one-credential-one-machine)).
- **An agent that is stopped says goodbye**, so that the console tells *stopped* from *gone*. And **each agent can have its own time** until its silence is a failure ([docs](docs/agent.md#silence)).
- **A blocklist can ask for two witnesses**, so that one agent that lies cannot have a partner's address blocked ([docs](docs/feeds.md#firewall-blocklists)). An event that comes more than an hour late says so.

### An admin's account

- **Whoever makes the deception quieter is heard**: marking a source as expected, switching a destination off or changing it, retiring an agent, taking decoys away. The organization's destinations are told at once, by name, and no setting turns that off. On request a second admin has to agree first ([docs](docs/approvals.md#what-makes-it-quieter)).

### Also

- **The health history ends.** A destination that was switched off said "failing" for ever; so did decoys and agents that are gone.
- **A Google Cloud reader that sees only the bait**: the connector can read one log view instead of the whole project's log ([docs](docs/cloud-tripwires.md#a-reader-that-sees-only-the-bait)).
- A second release key can be kept for the day the first is lost ([docs](docs/compromise.md#if-the-release-key-is-lost-or-taken)).
- webauthn 3.1, reportlab 5.2, authlib 1.10.

### Upgrading from 0.2.6-hf

1. Back up: `docker compose run --rm backup now`. Set `DF_VERSION=0.2.7`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d --force-recreate`. One short migration, no new deploy file.
2. Agents update themselves, a few first and the others a day later. Decoys keep their names, keys and plans.
3. **On each Linux host, run `service install` once more, and do not leave it out**: `sudo deceptionfield-agent service install`. Only then do the decoys run without rights and open no connection, and only then does the system watch the agent. The agent's page then says **Decoys**: *In a process without rights on the host*; until then it lists a problem. In a service file of your own, add `chroot` to `SystemCallFilter` if you use one, and `WatchdogSec=30`, `WatchdogSignal=SIGKILL` and `NotifyAccess=main` under `[Service]`.
4. **New notices**: when somebody makes the deception quieter, and when a credential is used twice. Machines that were copied together with their agent raise the second one: enrol the copy again with `--force`.
5. **In the first minute the health history closes what is long over**, such as a destination switched off while it failed. If its failure sent a notice, its end sends one too.
6. The new limits are off until you write them in `agent.json`. Nothing else is to be set.

**Rolling back**: set `DF_VERSION=0.2.6-hf` and run `docker compose up -d`; the database can stay as it is. Agents can stay. An agent that you put back yourself ignores `limits` and `log_hits`.

From 0.2.5-hotfix, follow [its steps](#upgrading-from-025-hotfix) with this version.

## 0.2.6-hf

Two gaps in 0.2.6, and small faults found while working with it. The database does not change.

- **Whoever opens a bait file on Linux has a name, however short their program runs.** A quick `cat` had often ended before the agent could look, and left a number and an incident of its own: 123 of 240 in our test, now none. The kernel asks the agent first now, for the bait files only ([docs](docs/agent.md#endpoint-mode-decoy-files)).
- **A destination that is switched off gets nothing more**, also not what waited already: that was tried again and again. It is put aside, and can be sent again once the destination is on ([docs](docs/notifications.md)).
- **A corrected destination gets what waited for the wrong one.** Until now waiting messages, and those sent again by hand, went on to the old address.
- **The kernels of the Linux decoys carry the build their makers gave them.** All 15 had an invented one, which changed when the agent started again.
- **The Linux behind Telnet**: errors stay out of pipes and `$(...)`, `name=$(some words)` works, `ps` shows the session as new, `ls` of two folders looks right. A download address that begins like an earlier one is no longer left out.
- **Console**: the commands of a session stand one on a line; a sign-in that a research decoy let in no longer reads as refused; a program that ended before it could be named says so.

### Upgrading from 0.2.6

1. **0.2.6 does not announce this release**: it cannot read the name. Back up: `docker compose run --rm backup now`.
2. Set `DF_VERSION=0.2.6-hf`, `docker compose pull`, `docker compose up -d`. No migration and no new deploy file.
3. **What waits for a destination that is switched off is put aside** in the first seconds after the start. To have it sent instead, switch the destination on before you upgrade.
4. **What waits for a destination you have edited** goes to its new address then.
5. Agents update themselves, a few first and the others a day later. They say **0.2.6-hotfix**: the ones installed today know that word, and would not take `hf` for a later version. It is the same release. Bait files are held from then on; nothing is to be set.

**Rolling back**: set `DF_VERSION=0.2.6` and run `docker compose up -d`. Agents can stay.

From 0.2.5-hotfix, follow [its steps](#upgrading-from-025-hotfix) with this version.

## 0.2.6

A check of the whole product: more than 50 faults mended, 14 of them serious. The most serious first: attacks that left no trace or raised no alert, two ways for somebody with an account to get more rights than they have, and answers that gave a decoy away.

### Attacks that were missed

- **Nothing an intruder sends can keep their visit from being recorded.** After 17 file commands on the FTP or Redis decoy, or a very long terminal session, the manager refused the whole record, password included. Now what is too much is cut ([docs](docs/protocol-decoys.md#what-a-connection-leaves-behind)).
- **Every password tried is an event**, on every decoy. Telnet, FTP, Redis, POP3, SMTP and the web decoys kept one for each connection, so a planted password tried first went unnoticed.
- **Every download address is found**, in quotes, through `busybox`, inside `sh -c` or in a cron line written through Redis; and `-O a.sh` no longer sends the fetch worker to a website of that name.
- **A threshold in a custom detection counts one client's hits.** An address that tried at three clients raised one alert, at one of them. It also looked at too few hits, so a slow attack stayed below it.
- **A planted password always alerts as one**, critical: also on a protected web page, and when it comes from a source marked as expected.
- **A password spray is seen** even after hundreds of tries with one name.
- **Opening and encrypting a bait file is one incident with a name**, not two of which the critical one names nobody. Two accounts that read a cloud bait are two incidents, also where the log gives no address: the console and the notices then name the account instead of `0.0.0.0`.
- **A client that is full no longer empties a quiet site** for a noisy one.
- **The noise pack never holds news of a break-in** (`exposed-service-scanning`, off by default).
- SQL sent as most programs send it is recorded and answered; so are web requests of any size, all SNMP and SIP guesses, and the folders a Docker container asks for, in both forms.

### Alerts that came late

- **Signing in under attack is 16 times faster to record** with 250,000 hits stored (100 sign-ins: 8.9 s before, 0.55 s now). Agents gave up after 4 seconds and sent the same batch again.
- **One destination that does not answer holds up no other.** Health notices wait in the queue like every notice.
- **One failing job no longer ends the delivery worker**, a detection pass no longer keeps a site waiting, and Microsoft Sentinel is tried again when its sign-in service has trouble.
- **An expected source is expected at canary links too.**

### Security

- **Bait in users' profiles is written inside their home folder only.** Where it was switched on (`DF_AGENT_PROFILES=1`, `--unconfined`, macOS), a local user could use a link to make the agent create a file elsewhere that then belonged to them, and so become root. The normal Linux service was not affected ([docs](docs/breadcrumbs.md)).
- **A copied session gives itself nothing lasting.** New recovery codes, another factor, a feed token and an invitation of a client admin need a second factor given in the last 15 minutes ([docs](docs/sign-in.md)).
- **The second admin sees what they approve**: before and after, whole lists, a certificate's fingerprint. The public address, the host names, trusted proxies and turning an MSSP admin off need one too ([docs](docs/approvals.md)).
- **A good update is tried again** after a day, or at once with **Update everyone now**, and one client's machines hold it for nobody else.
- Everything that changes a sensor, its plan or a site's destination is in the audit log; unfinished uploads are limited for each sensor; more file types that run something are refused as bait.

### Decoys that gave themselves away

- **Real build numbers.** Kubernetes, MongoDB and Elasticsearch decoys named builds that do not exist, the same everywhere. They now say what the makers' own programs say.
- **HTTP's own date format** in the Docker, printer, router and AI decoys. One search found every installation.
- **Every decoy has contents of its own**: containers, databases, keys, mails, processes. They were the same everywhere.
- **The Linux behind Telnet answers like one**: pipes, `grep`, `awk`, variables, files that stay, about 150 commands, and notes, scripts and a history that differ on every decoy ([docs](docs/research.md#the-fake-shell-telnet)).
- **A Windows server answers as Windows** on every port of its own, and names its own version over LDAP.

### Console

- **Lists, certificates and single sign-on can be typed in Settings**, not only pasted: a comma used to vanish as it was typed. A certificate is checked before it is saved, and saving one setting no longer throws away what was typed in another.
- **Apply to agents**: a changed decoy plan reaches the machines that already run, with a preview for each of what is added, changed and taken away. The console used to point to a button that did not exist ([docs](docs/agent.md)).
- **Close many incidents at once**: some, or all that match the filters, with one reason and one note ([docs](docs/console.md#incidents)). Chat and email get one message for it, not one for each.
- **An incident with thousands of hits opens at once** (5,000 findings: 0.04 s, was 0.64 s) and closes in 0.1 s (was about 9 s).
- **The incident list keeps its filters and its place**, can show one client, and says when there is something new.
- **Backups that are readable although a certificate is set** are reported by the install health, and the upgrade steps take the release's deploy files. Without them, encryption stayed without effect.
- Whoever can approve a request sees that one waits; a cloud connector in `manager.toml` that hides those of the console is named; a page that fails says so and offers a way back; the numbers of a busy source are complete.
- **API**: an incident's `timeline` holds its first 200 findings (`timeline_next` and `GET /incidents/{id}/findings` have the rest), and `GET /operations/placements` answers 30 a page.

### Upgrading from 0.2.5-hotfix

1. The console announces this release. Back up: `docker compose run --rm backup now`.
2. Take the files of this release's `deploy/` as [Upgrade](docs/backups.md#upgrade) says, set `DF_VERSION=0.2.6`, pull, `migrate` (0065 and 0066) and start with `docker compose up -d --force-recreate`. The first migration builds an index over the stored hits: seconds for hundreds of thousands.
3. **Decoys answer differently, once.** What they hold is new, and so are the build numbers of three of them. Names, versions, keys and certificates stay.
4. **More hits**: each password tried is one. A site that is nearly full forgets old hits sooner; look at its limit.
5. **Scripts that make feed tokens or invite client admins with an API token** are refused now (403 `step_up_required`): do it signed in. Other invitations work as before.
6. **With a second admin switched on**, turning an MSSP admin off needs them too. For an account in the wrong hands, use `deceptionfield passwd` and `deceptionfield mfa-reset` on the host.
7. **Users who link their dotfiles to a place outside their home folder** get no bait there; the agent says so.
8. Agents update themselves, a few first and the others a day later.

**Rolling back** to 0.2.5-hotfix: put its deploy files back, set `DF_VERSION=0.2.5-hotfix` and run `docker compose up -d`. It runs on the newer database, and agents can stay on 0.2.6.

## 0.2.5-hotfix

Closes the ways in which a manager, an admin account or a backup in the wrong hands could reach your machines, and mends four things in 0.2.5. Decoys stay as they are.

### Security

- **Agents take an update only when it is signed with a key kept offline**, and only a later release. Until now an agent compared a checksum that came from its manager, so whoever had the manager could run any program on every machine. The feature list said that agents check a signature; they did not ([Automatic updates](docs/agent.md#automatic-updates)).
- **Limits in the agent on what a manager can write**: no file that can run a program, and in users' SSH settings, shell histories and saved sessions only the lines breadcrumbs consist of. Until now a manager could have added a setting that starts a program ([What a manager can make it do](docs/agent.md#what-a-manager-can-make-it-do)).
- **The network decoys run in a process without rights**: no root, no capability, no view of the disk. A flaw in a decoy no longer gives the host ([The decoys' own process](docs/agent.md#the-decoys-own-process)).
- **Agent updates go to a few machines first**, the others a day later, and stop when one of the first puts it back.
- **A second admin approves** what one stolen account must not do alone: showing captured passwords, changing where updates come from, updating everyone. Off until you switch it on ([docs](docs/approvals.md)).
- **Backups can be encrypted** to a certificate whose key is not on the manager ([docs](docs/backups.md#encrypt-them)).
- **What comes from the internet meets a process without a console**, behind Caddy and the tunnel, and the console can be limited to your own addresses ([docs](docs/reachability.md#the-public-paths-without-the-console)).
- **The audit log leaves the host**: each entry is also a line of the service's log, for your SIEM ([docs](docs/notifications.md#the-audit-log-in-your-siem)).
- **A planted password that looks like a real one is said to**, and the form makes one up.
- New: [If the manager is taken over](docs/compromise.md), what to do and what to prepare.

### Mended

- **Whoever opens a bait file is named, also the second person.** For a minute after the first opening the agent only counted the next ones. The count came without a name and opened an incident of its own, as if a stranger had been there; and a second person within that minute was never named at all. Now each person is counted separately: a repeat joins the first incident under its reader's name (*opened 2 more times by j.doe*, `finding.alert` `repeat`), and a second person gets an incident of their own at once.
- **The map and the blocklist figure say when nothing was looked up, and why**, instead of *0% of 0 public sources* and an empty map ([When nothing is looked up](docs/enrichment.md#when-nothing-is-looked-up)). The service behind them no longer stops when it cannot use its folder: it says so.
- **Country data by hand**, for a manager without internet: `enrich fetch FOLDER` on a machine that has it, `enrich load FOLDER` on the manager ([Without internet](docs/enrichment.md#without-internet)).
- **An address for canary links per client** ([docs](docs/canaries.md#settings)). A link whose address cannot be reached where it is planted never fires. The manager answers to that name, and to the **Canary link base** of the settings, by itself; it used to refuse a name that was not under **Allowed host names** too.

### Upgrading from 0.2.5

1. **0.2.5 does not tell you about this release**: it cannot read the name. Later releases are announced as before.
2. Back up: `docker compose run --rm backup now`. Take `compose.yaml`, `ingress.conf`, `backup.sh` and the `caddy/` folder from this release's `deploy/`. Set `DF_VERSION=0.2.5-hotfix` in `.env`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` (0063 and 0064) and `docker compose up -d`.
3. **With a Cloudflare tunnel**, change its service from `http://manager:18720` to `http://public:18720` in the dashboard. The old one works, but publishes the console too.
4. **Agents update themselves**: a few within minutes, the others a day later (**Settings, Agents**). An agent of 0.2.5 still takes this update on its checksum alone; from then on the signature counts.
5. **On every Linux host, once**: `sudo deceptionfield-agent service install`. The service of an earlier release does not let the agent give its decoys a process without rights; until then they run as before, and the agent's **Status** tab says so. Windows and macOS need nothing.
6. Consider **a second admin**, **encrypted backups** and the audit log in your SIEM. They are off, or need you, by design.
7. **In a SIEM**, a record with `repeats` may now have `actor` too, with the user only.

An agent refuses decoy files that can run a program (`.bat`, `.exe`, `.lnk`, `.xlsm` and the like) from now on. Ones it placed before stay as they are; give new ones another name.

From 0.2.4, follow [Upgrading from 0.2.4](#upgrading-from-024) with this version. **Rolling back** to 0.2.5: remove the backup certificate, put the four deploy files back, set `DF_VERSION=0.2.5` and run `docker compose up -d`. It runs on the newer database; the new settings are then not used. Agents stay on 0.2.5-hotfix, which works with a 0.2.5 manager.

## 0.2.5

Closes seven new gaps. Read [Upgrading from 0.2.4](#upgrading-from-024): **a full site now forgets old hits by itself**.

### Nobody can blind a site by filling it

- **A full site never refuses a hit.** At its limit a site turned every new hit away and the agent gave it up after three tries, so whoever flooded the decoys could then use a stolen password unseen. It now forgets old hits instead, the least important first: those that raised nothing, then low, medium, high and, last of all, critical ones ([How much is kept](docs/architecture.md#how-much-is-kept)).
- **It says so**: a health event and notice at 80 percent and when it starts to forget, how full each site is in the console, and one audit entry a day with what was forgotten.
- **Keep hits for a number of days**, for each site, in the console, by API or with `site keep`. Off by default. It replaces a clean-up job of your own.

### Know that somebody could touch a decoy

- **Check reach**: a client's agents try each other's decoys and send nothing, and the Monitoring page says *media-1 reaches 3 of 31 decoys*, which it does not, and why ([Check reach](docs/monitoring.md#check-reach)). At the press of a button, or every so many days with a notice when a machine loses its way. The limits are in the agent: private addresses only, never itself or a metadata address, 256 connections in nine minutes. An intruder who signs in meanwhile raises what they always would.
- **Last touched**, for every decoy, bait file and surface, kept by the manager. The agent's Status tab said *Never* again after each restart.
- **Honest words**: a surface with a working decoy is now *Decoys up*, not *Protected*. The API's values are the same.

### New bait, new decoys

- **A bait secret and a bait bucket on Google Cloud** ([docs](docs/cloud-tripwires.md#a-bait-secret-and-a-bait-bucket)): whoever reads one raises `cloud-bait-read`, critical, and the alert names the account that did. It catches an intruder who already has an account that works, which a honey key cannot. Tested against a stand-in for Google's log, not yet on Google Cloud.
- **The agent serves the web decoy over HTTPS** ([docs](docs/protocol-decoys.md#a-web-decoy-over-https)), with a certificate of its own that survives restarts, or yours, which certbot can renew. The private key never goes through the manager.
- **A password planted at one client is recognised at another** where you ask for it, for a decoy on the internet ([docs](docs/breadcrumbs.md#used-at-another-client)). Two incidents: one where it was used, one where it was stolen. Neither client sees the other's name.

### Running it

- **`enroll-token`** makes an agent's enrolment token from a script, without a console account ([docs](docs/agent.md#install-from-the-console)).
- **A version is one build.** The release workflow is started by hand, refuses a version that was published before or whose CI is not green, and publishes last, with every file attached. 0.2.4 was published twice; both builds take this update by themselves.
- CI no longer runs on macOS, whose machines often never came. The macOS agent is built and released as before, and its code is checked for compiling only; its tests are run by hand.
- Clearing old hits is up to ten times faster on a large site.
- Documentation said the agent has no SSH decoy. It has had one since 0.2.4.

### Upgrading from 0.2.4

Your decoys go on as they are. Either build of 0.2.4 upgrades the same way, and agents update themselves unless you turned that off.

1. **Decide about old hits first.** A site or client at its limit forgets the least important hits by itself from the first new one on. If you must keep everything, raise the limit (`quota SITE N`, `client quota SLUG N`), or send the hits to a SIEM or an archive, before you upgrade.
2. **Back up**: `docker compose run --rm backup now`.
3. Run the new `install.sh` again for the deploy files, as for [0.2.4](#upgrading-from-024rc2). Set `DF_VERSION=0.2.5` in `.env`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d`. Migration 0061 adds tables and columns, 0062 fills *Last touched* from the hits you have. Both can be undone.
4. **A clean-up job of your own** (`retention SITE DAYS --execute` from cron) can go: set the same days as **How long hits are kept**, wait a day, compare, then remove it.
5. **Off until you turn it on**: reach checks by schedule, passwords planted at other clients, keeping hits for a number of days. Nothing connects to another machine until somebody presses **Check reach**.
6. **In a SIEM**: `cloud-bait-read` is a new rule, `deceptionfield.health/1` has two new kinds (`room`, `reach`), and a planted password's title may end in *planted at another client* or *used at another client*. The [Wazuh rules](docs/wazuh.md) have one more: 110814.

**Rolling back**: first disable bait secrets and buckets and take `https` listeners out of agents' plans, which 0.2.4 does not know. Then `docker compose down`, restore the backup, set `DF_VERSION=0.2.4`, `docker compose up -d`. Agents can stay at 0.2.5.

## 0.2.4

The first final release of 0.2.4. It closes 21 gaps an MSSP reported from running 0.2.4rc2, and the defects found while fixing them. Read [Upgrading from 0.2.4rc2](#upgrading-from-024rc2).

### Decoys that answer correctly

- **UDP decoys (SIP, SNMP) answer from the address that was asked.** On a host with several addresses the answer left from another one, so a phone or scanner dropped it and the decoy looked dead. Events name the address reached. A second request within 10 seconds is answered too: before, an OPTIONS followed by a REGISTER lost the sign-in.
- **The MySQL decoy signs clients in as the version it claims does**: `caching_sha2_password` and TLS for MySQL 8 and later, `mysql_native_password` for MariaDB. The listener's `banner` sets the version (`8.4.3`). A planted password is recognised with either method.
- With research capture, current MySQL and MariaDB clients can use the decoy: their first query failed with *Malformed packet*, and commands were recorded with two stray characters in front.
- **The HL7 decoy answers with the current time** and with the application and facility the plan or the persona names, under its own control numbers. It answered `EPIC`, `MAIN-HOSP` and 1 December 2024 everywhere.
- The Docker decoy's `/version` agrees with the rest of what it says, and the Elasticsearch decoy's indices and documents differ per agent. The fingerprint suite now asks such decoys more than one question.
- A decoy's TLS certificate stays the same for the whole run however many it has.

### Findings that say who, where and what

- **Records name who touched a decoy file**: `actor` has the user, the program and its process id, also in OCSF (`actor.process`) and CEF. Before, only the user was there, and only inside OCSF.
- **A stolen password names the host it was read on**, in the finding's title (*stolen from web-02*), in `planted`, and in every chat, email and ticket.
- **Canary tokens and bait cloud keys are named by their label**, not an internal id, in the title and in `token`.
- **`finding.alert` tells a new or worsened incident from a repeat** (`opened`, `raised`, `repeat`), so a SIEM can send one email per incident without missing the moment a scan becomes a break-in.
- **A dead decoy reaches every place that keeps records**: archive files, Elasticsearch, syslog, Splunk and Sentinel, not only chat, email and webhooks. Such records are queued and retried ([Health records](docs/monitoring.md#health-records)). An optional heartbeat record lets a SIEM notice that the manager itself is gone.
- **Who opened a file on Linux is a name**, not a number, and it is the person who signed in, even through `sudo` (*j.doe as root*).
- **[Wazuh rules](docs/wazuh.md)**, tested against Wazuh 4.14: one alert per incident, a headline that says what happened, and an alert when a decoy dies.

### One agent, many believable servers

- **An agent can be several servers**: every address its own, or the ones you name, each with its own system, versions, names, uptime, keys and certificates ([Several servers on one agent](docs/fingerprinting.md#several-servers-on-one-agent)). Twenty addresses on one agent were twenty times the same server. Off until you set it.
- **A listener can serve some addresses only** (`listen_on`), so one port can be another service on another address.
- **The decoys' keys and certificates survive a restart**, in the agent's state folder. They were new each time.
- The SMB decoy keeps its server GUID. It gave another on every connection.

### SSH bait has somewhere to lead

- **An agent serves an SSH decoy** (`ssh`): it records every password tried, the client's version and HASSH and the keys offered, and refuses them all ([SSH](docs/protocol-decoys.md#ssh)). History lines, SSH configs and saved sessions led to a decoy only the Docker sensor could serve. No session can be opened on it; Cowrie stays for that.

### Bait where you want it

- **Breadcrumbs go on the agents you choose**, by name or group, and can be moved later ([On which agents](docs/breadcrumbs.md#on-which-agents-in-whose-profiles)). They went on every agent of the client.
- **History, SSH and saved-session bait takes a list of accounts** to include or to skip. It went in every user's profile.
- **An agent can start with nothing**, or with a manifest you give with its token, and join a group. It always opened the plan's port and wrote its files at once.
- **AWS, Azure and Google Cloud bait keys can be placed on agents** from the token's row, so opening the file raises a finding as well as using the key.

### Daily operation

- **A sensor counts as healthy for 90 seconds** after a report, not 30. An agent on a busy host flickered between healthy and stale, with a notice each time.
- **The installer honours `compose.override.yaml`** (and `COMPOSE_FILE` in `.env`), and so do the commands it prints: they named `compose.yaml` with `-f`, which leaves the override out.
- **Run on a finished install, it names each deploy file that differs** from the release and writes the new one beside it as `FILE.new`; `DF_UPDATE_FILES=1` takes the release's and keeps yours ([details](docs/install.md#your-own-changes-and-the-releases-files)).
- **`deceptionfield sensors list`** prints every sensor and agent with its client, group, state, last report and version (`--client`, `--json`).
- **An agent that serves no port counts as an endpoint** in coverage, the health page and the API, those already deployed included.

### A clearer console

- **Adding a client takes three steps**, and one of them is running a command. The install screen lists the decoys the machine will get, gives the command, then says when the agent has connected, shows the exact address to open and says when that test has arrived. It took five screens, and nothing said whether the agent had connected.
- **The suggested decoys no longer have to be reviewed** to go on; they can be, as one line each. They are saved when you install with them.
- **Setup can add another agent to a client that has one.** It offered only a new key for a Docker sensor, under the agent's site.
- **A client is one place with tabs**: Overview, Incidents, Monitoring, Agents, Decoys, Destinations and Settings. It was one page 5,000 pixels long with separate pages beside it. Links to its sections still work.
- **The menu is in three groups and marks where you are**, inside a client and in Operations too. Settings has a menu beside it, by what each page is about, in place of 13 tabs over two rows.
- **Colour means one thing**: green works (it was a grey blue that looked like *off*), only a severity is framed, and orange is the next thing to do. A setting's **Save** turns orange once you have changed it.
- **An incident's actions and facts stay beside its timeline** as you scroll. Playbooks stand side by side, with a filter for those in use, and the built-in detections line up.
- Operations shows the stand-in sensor of a site's canary tokens as *Canary tokens*, not an id of 31 characters, and times in your own time zone.
- On a phone, tables scroll in their own box. Eight pages scrolled sideways as a whole.
- The dashboard is as it was.

### The version, upgrades and your own settings

- **The header shows the version you run**, to your own staff only, **and says when a newer release is out**, to administrators. **Settings, Health and backups, Updates** has the commands to upgrade, which take a backup first ([Updates](docs/backups.md#updates)). The worker asks GitHub once a day and sends nothing about your install; `updates.check` turns it off.
- **Your settings**, from your name in the header: time zone, clock and exact or relative times for the whole console, the page that opens when you sign in, and for administrators the organization's branding, which only the setup wizard could set.
- **API tokens have a page**: make one with an end date, see when it was last used, revoke it. It took the API.
- **See where you are signed in**, and sign out one device or all the others.
- **Making an API token needs a recent second factor.** A token works without one, so a session left open was enough to make lasting access.
- The header stays in one piece at every width. Between 960 and 1,200 pixels it ran off the page.

### Safety and accounts

- **Change your password** on **Your account**, or anyone's on the host with `deceptionfield passwd USERNAME`. Either ends the account's other sessions. There was no way to before.
- **The agent's Linux service is limited to what its decoys need**: four capabilities, a read-only host, bounded system calls and memory ([The Linux service](docs/agent.md#the-linux-service)). It ran as root without limits. Existing hosts: run `deceptionfield-agent service install` once.
- The installer sets its own `umask` and the service checks who can write its program: under an open `umask` any local user could have replaced a binary root runs.
- **An update that dies at once is put back** on Linux. The code that rolls back was in the new binary, so one that never got that far was restarted forever.
- **A Google Cloud connector needs no key file** on Google Cloud: `identity = "metadata"` uses the machine's own service account.
- **A private certificate authority** for agents (`DF_AGENT_CA_FILE`, `enroll --ca-file`) and the Docker sensor (`ca_file`).
- **A name of your own** for the agent's program, service and folders (`DF_AGENT_NAME`).
- **An agent keeps working when its manager is put back to an older release.** It went on sending what the newer one had asked for, and the older one refused every report until the agent was restarted.
- **Bait an agent cannot take off at the moment stays on its record** and is taken off when it can. The record was dropped, and the bait would have stayed in the user's files.
- The agent's Status tab shows its last automatic update again; the API left it out.

### The second build of 0.2.4

0.2.4 was published a second time, with what its first user found. The version is the same; **Settings, Health and backups, Updates** shows which build you run.

- **A file alert names the person.** Someone who signs in through Google OS Login, LDAP or Active Directory was a number (`900123456`), because the agent reads only `/etc/passwd` by itself. It now asks the host's `getent`.
- **A file alert names the file**: in its title (*Restricted decoy file opened (payroll.txt)*), in every record (`decoy`: `title`, `file`, `location`), in CEF (`fname`), and in Wazuh (rule 110813). It gave an internal id.
- **No decoy calls its domain `DEFAULT`.** The first client is named *Default client*, and that became the Windows domain. New installs get a common one until you set yours; one that already claims `DEFAULT` keeps it, and **Decoy identity** says so.
- **A server on an agent can be given its system** (`os`): Windows Server 2016, 2019 or 2022, Ubuntu, Debian or Rocky. A domain controller could be a Rocky Linux host underneath. Decoys that would show Linux on a Windows server are refused.
- **A bait key goes in the folder you choose**: *Place on agents* always used the public documents folder.
- **One agent serves up to 128 decoys**, and 64 servers; it was 32 of each. The agent's page counts them.
- **An install with no internet can look for new versions** in a copy on its own network (`updates.url`).

**If you run the first build:** back up, `docker compose pull`, `migrate`, `docker compose up -d`. Migration 0060 only keeps the domain your decoys claim. **Replace the agents by hand** ([Upgrade](docs/agent.md#upgrade)): they take an update only when its version is higher. Until then an agent names people by number and draws its servers' systems; the rest works at once. A SIEM rule that matches the exact title of a file finding needs a change.

### Upgrading from 0.2.4rc2

Nothing your decoys do changes until you set it, except where they answered wrongly. Agents update themselves.

1. **Back up**: `docker compose run --rm backup now`.
2. **Take the deploy files**: run the new `install.sh` again. It changes nothing of yours, names each file that differs and writes the release's beside it as `FILE.new`. Move your own changes into `compose.override.yaml`, then run it with `DF_UPDATE_FILES=1`.
3. Set `DF_VERSION=0.2.4` in `.env`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d`. The migrations are 0057 (health records), 0058 (what an enrolment token starts its agents with), 0059 (updates, preferences and devices) and 0060 (keeps the domain your decoys claim); all can be undone.
4. **Agents** follow within a minute, unless updates are off. On each Linux host, once: `sudo deceptionfield-agent service install`. It limits the service and moves the program to a folder of its own. A host that already has bait in users' home folders keeps the right to write there, so that the bait can be taken off again; for new bait of that kind add `--profiles`.
5. **Parsers and rules in a SIEM.** Records gain `actor`, `planted`, `token`, `repeats` and `finding`, and lines of a new kind, `"schema": "deceptionfield.health/1"`, arrive at every record destination. A rule that matches exact titles may need a change: a planted credential's title now ends with *(stolen from HOST)*, a token's with its label. **Settings, Health and backups** (`health.records`) turns the new lines off.
6. **MySQL and HL7 decoys answer differently**: MySQL 8 personas ask for `caching_sha2_password`, HL7 acknowledgements carry the present time and the persona's or the banner's names. A test that expects the old answer needs a change.
7. **`healthy` means a report in the last 90 seconds**, and an agent that serves no port counts as an endpoint, so a client's coverage may move.
8. **An SSH listener in an agent's plan starts serving.** It was refused before.
9. **The worker now asks GitHub once a day** whether a newer release is out. If nothing may go out from this host, put `[updates]` with `check = false` in `manager.toml` before you start 0.2.4.
10. **A script that makes API tokens** through a browser session gets 403 `step_up_required` when its second factor is older than 15 minutes. Tokens you have keep working.

**Rolling back**: `docker compose down`, restore the backup, set `DF_VERSION=0.2.4-rc.2`, `docker compose up -d`. Leave the agents at 0.2.4: they work with an rc2 manager (tried), and what they fixed stays fixed.

## 0.2.4rc2

The second release candidate. It fixes everything 0.2.4rc1's end-to-end testing found (the gap register's 98 code rows) and four defects that running the real install, backup and restore, Let's Encrypt, Suricata and others in containers found. No feature was added: what is left before 0.2.4 is checking it on real systems.

### Fixed: security

- **Trusted proxies work.** The manager's web server passed `X-Forwarded-For` only from a trusted peer it did not know about, so hits through Caddy, a tunnel or your own proxy were credited to the proxy. Now the manager alone decides which peer is a trusted proxy. On Compose, Caddy's and cloudflared's addresses are built in and merged with the console's list, which is no longer locked; Settings shows the addresses in effect. Run end to end through Caddy with a forged header.
- A `*_file` field entered in the console takes a typed secret, never a host path, and an archive path must be under `exports/`. Values 0.2.4rc1 stored are refused, not read.
- **Install settings change only after a recent second factor**: a console session whose code or passkey was used in the last 15 minutes. The console asks once and retries. API tokens can still read settings, and get `403 step_up_required` for a change.
- Wrong passwords are throttled per address and user name (10) and per address (30) for 15 minutes, audited as `signin.lockout`; the account itself is never locked.
- `sensor_image` must be an image reference, and kits quote it. Research CSV cells cannot start a formula. MCP returns reverse DNS, AS name, city and region under `untrusted`. Bidirectional overrides are stripped from notes.
- A NUL byte in a path, query or body answers 400 or 422, never 500.

### Fixed: data

- Retyping a destination profile's secret no longer breaks destinations saved earlier; migration 0054 repairs those 0.2.4rc1 left, and a secret that is gone is a clear delivery error.
- Events dated over 10 minutes ahead of the manager or 90 days behind are refused, with a reason that names the clock.
- Enrolment reuses an existing site by name, and a long client identifier still leaves room for its sites.
- **Make new recovery codes** shows the codes, and **Saved** stays on screen: a page keeps its data while it reloads.

### Fixed: deployment

- **Every install with `DF_PUBLIC_HOST` failed to start Caddy**: the manager, which starts first, took Caddy's fixed address. Dynamic addresses on the `public` network now come from `.128` up, on a /24.
- **Decoy replies on Compose** go through the ai-worker, on a new internal network `ai` that only it and the manager join; the manager still has no route out. Health says when replies are on and the ai-worker is not running.
- **A restore on a new host** works as documented: the restore gives the database the backup's password, backups hold the bundled sensor's key, and the steps copy `sensor/` too. A sensor whose key is refused says so in its log.

### Fixed: operations and console

- Audits for site quotas and retention purges; none for a change that changes nothing; a pinned setting cannot be reset from the console.
- Health: a failed reachability self-test is a problem, a sensor's `healthy` follows its problems, **Back up now** says when there is no backup service, and recent errors come from every service.
- Settings shows the value a `manager.toml` pin shadows, checks the email destination, says range errors inline and names fields as people read them.
- Destinations refuse private and plain-HTTP addresses at save, honour `Retry-After` up to five minutes, keep test results across edits and show test sends in the delivery log.
- Feeds fold hits per token and source, Suricata content rules match any port, and the **adb rule fires on a real adb client** (it never did). Deleting a blocklist and revoking a token ask first.
- Reports: a font uploaded in the console applies without a restart.
- Incidents can be reopened; an incident under an expected-source mark shows it with **Withdraw**; a detection lists every error at once; an MSSP admin can deactivate an account.
- The console fits a phone, has one not-found page, guards organization pages by role, names every row button, and formats every date one way.
- The setup wizard's alert step makes a real organization destination.
- The API answers an unknown method with a JSON 405, refuses forged pagination cursors and out-of-range `days`, and applies one rule for who sees `/org` and the setup checklist.

### Fixed: agent and decoys

- Five values every deployment answered alike (Redis's key count, memcached's memory limit, Ollama's models, ComfyUI's server header, a printer URI naming localhost) now come from each sensor's persona. The fingerprint suite compares every decoy's answers under eight personas, token by token.
- Decoy paths may contain dots (`/.env`, `/.git/config`); `..` is refused. The default plan gains both.
- On Linux the default plan's decoy files land on a fresh server (`/srv/share` is made when `/srv` exists).
- A refused event batch says which field and why, never the value, on both sides.
- Packet capture reads a pcapng file at each interface's own timestamp resolution (`if_tsresol`) and reads bare-IP and loopback interfaces as well as Ethernet. CI now runs a real pktmon session on Windows, records real traffic and reads it back. pktmon records nothing of a connection to the host's own addresses, so a test hit from the agent's own machine uploads no packets (docs/packet-capture.md).
- A setting typed in the console the moment the page appeared could be put back to the server's value before it was saved; a form's draft is now set as it renders.

### Fixed: command line

- An expected failure is one `error:` line and exit 1, never a traceback (`DF_DEBUG=1` shows it). A bad `--config` is named. Every command has help and says what it changed.
- A client name cannot be blank; a client's quota, like a site's, is at least 1; retention is 1 to 36,500 days.
- `check` also reports unapplied migrations, destination profiles that do not validate and secret files it cannot read. `worker --once` runs the minute jobs too. A detection file that is not UTF-8 is that file's problem.

### Verified

Run against the real software in containers: the Compose install, backup and restore on a new host (`scripts/verify-restore.sh`); Let's Encrypt through Caddy against Pebble; Cowrie's personas; Suricata over traffic from redis-cli, the docker CLI, curl, psql, MySQL and adb (now in CI); Samba's smbclient; a self-hosted Ollama through the relay; the MISP feed against PyMISP; two managers behind the ingress. Runbooks for a Linux server, Windows, a Mac and Azure cover the rest, with `scripts/azure-sentinel-setup.sh` for Sentinel.

### Upgrading from 0.2.4rc1

1. **Back up**: `docker compose run --rm backup now`.
2. Take the release's `deploy/compose.yaml` and `deploy/backup.sh` into `DF_HOME`. They add the `ai` network, widen the `public` network (Compose recreates it on `up`), and give the backup service the bundled sensor's folder.
3. Set `DF_VERSION=0.2.4-rc.2` in `.env`, then `docker compose pull`, `docker compose run --rm manager --config /config/manager.toml migrate` and `docker compose up -d`. The migrations are 0054 (repair destinations whose secret 0.2.4rc1 dropped), 0055 (sign-in failures) and 0056 (heartbeats).
4. **Settings changes need a recent second factor.** A script that changed settings with an API token gets `403 step_up_required`: change those settings in the console, or pin them in `manager.toml`.
5. **A `*_file` path typed into the console** in 0.2.4rc1 is no longer read: such a destination's deliveries say so. Enter the secret itself in the console, or name the file in `manager.toml`.
6. **Decoy replies from a self-hosted model** need the ai-worker: add `ai` to `COMPOSE_PROFILES` in `.env`, then `docker compose up -d`.
7. **Trusted proxies**: on Compose, Caddy and the tunnel are trusted without a setting. Remove any workaround you put in front of token traffic, and keep only your own proxies in the console's list.
8. **Clocks**: agents and sensors whose clock is more than 10 minutes off have their events refused; the sensor's status shows its clock skew. Set their clocks (NTP).
9. **Command-line scripts**: commands now print a line saying what they changed, failures are one `error:` line with exit 1, and `client quota` refuses 0.
10. Agents of 0.2.4rc1 update themselves to 0.2.4rc2 unless updates are off. The new default decoys (`/.env`, `/.git/config`) go only into new plans.
11. **A backup from 0.2.4rc1 restored on a new host** has no `sensor/`: after the restore, give the bundled sensor a new key with `docker compose run --rm -v "$DF_HOME/sensor:/sensor" manager --config /config/manager.toml rotate build --out /sensor/sensor.key.new`, move `sensor.key.new` over `sensor.key` and `docker compose restart sensor`. Backups taken by 0.2.4rc2 hold it.

## 0.2.4rc1

A release candidate. 0.2.4 turns Deceptionfield from decoys that notice a touch into decoys that catch lateral movement and keep what an intruder does: protocol decoys for the services intruders move through, breadcrumbs that lead to them, decoy hosts and poisoner detection on the LAN, file tokens and web app traps, and research capture on by default. It also adds what an analyst needs next: who is behind an address, what one address did across every client, insights, custom detections, playbook packs, agent health and opt-in packet capture. **Read [Upgrading from 0.2.3](#upgrading-from-023) before you upgrade: research capture changes what is kept.**

### Added

**Protocol decoys** ([docs](docs/protocol-decoys.md))

- The agent, and the Docker sensor through the agent's engine, serve 29 protocol decoys: SMB, Remote Desktop, LDAP, SQL Server, MySQL, Redis, Telnet, FTP, SNMP, VNC, Git and the Kubernetes API; Elasticsearch, PostgreSQL, MongoDB, the Docker Engine API, MQTT, Memcached, SIP, printers (IPP), DICOM, HL7 over MLLP, Android debugging (ADB), TR-069, SMTP and POP3; and the AI model servers Ollama, OpenAI-compatible APIs (vLLM) and ComfyUI. Each speaks enough of its protocol to read who signs in and how the client speaks, then refuses.
- Each connection is one event, with the user, domain, workstation, NTLM version, the client's Windows version and a client fingerprint. The fingerprint names known tools: impacket, NetExec, smbclient, nmap and the MySQL and Redis clients.
- **Challenge-responses are never stored.** An NTLM, MySQL or VNC response is tested at ingest against the client's honey and breadcrumb passwords and kept only as an HMAC fingerprint without its challenge, so it cannot be cracked even with the key. A test asserts that neither the challenge nor the response reaches the database, the logs or an export.
- A cleartext password (FTP, Telnet, Redis, LDAP simple bind, SQL Server, SNMP, HTTP, PostgreSQL, MQTT, SMTP, POP3) is kept as a keyed fingerprint and a shape: length, character classes and a mask. With research capture it is also kept as encrypted cleartext.
- Rules:
  - `decoy-lateral-movement` (critical): a domain account on SMB, RDP, LDAP or SQL Server;
  - `breadcrumb-followed` (critical): a planted password used;
  - `decoy-exploit-attempt` (critical): Redis rogue master, `CONFIG SET dir`, `MODULE LOAD`, SQL file access, FTP `SITE`, and with the new decoys a Docker container create or host escape, PostgreSQL `COPY ... FROM PROGRAM`, Elasticsearch and MongoDB dumps and wipes, a MongoDB ransom note, `flush_all`, SIP toll fraud, an ADB shell download, the TR-069 command injection, an SMTP open relay, a ComfyUI node install and an Ollama model pull;
  - `medical-device-probed` (high): DICOM or HL7 spoken to a decoy. Only names of services are kept, never patient data;
  - `password-spray-detected` (high): one password against five user names, or on three clients' decoys;
  - `kube-api-probed`, `printer-probed` and `ai-api-prompt-captured` (medium). A prompt's text is kept only with research capture.
- Every parser has a Go fuzz target, and a test fails if a protocol lacks its listener, fuzz target, documentation, console name or rule.
- Ports from 1. A port below 1024 goes only to an agent that can bind it (`privileged-ports`: root on Linux; Windows and macOS). An older agent is sent only the decoys it says it serves.

**Fingerprint resistance** ([docs](docs/fingerprinting.md))

- **Every sensor's decoys claim their own identity**: an OS, the versions of its services (from one real release, so they agree), Windows and Linux host names, a domain, an uptime and a last sign-in. Before, every deployment answered with the same versions, names, ids and dates, so one seen was every one found. The seed comes from the manager, keyed with its secret, per sensor; the domain from the client's name unless an admin sets one. The client page shows what each sensor drew and can draw new identities.
- Windows decoys (SMB, RDP, LDAP, SQL Server) answer with TTL 128, others with 64; decoy listeners are plain TCP rather than Go's default Multipath TCP; a connection's first answer waits a few milliseconds at random; certificates and decoy files are back-dated.
- Cowrie gets its own host name, kernel and OpenSSH build per install (`deploy/cowrie-persona.sh`), replacing its stock ones, which are known tells.
- **Tarpits**: `tarpit: true` on a tcp or http listener holds scanners, endlessh-style, up to 64 at a time.
- A fingerprint suite probes every decoy under several personas and fails on a known honeypot tell or on a decoy that answers alike everywhere (`tests/fingerprint/tells.json`).

**Decoy replies by a self-hosted model** ([docs](docs/llm-replies.md))

- With a self-hosted AI provider set, decoys on research deployments ask the manager to write what their script cannot: Telnet's shell for unknown commands, the HTTP decoy for unknown pages, POP3 message bodies and the AI decoys' completions. On by default once such a provider is set; a hosted provider is never used for it.
- Each reply has 3 seconds, a per-client daily budget (500) and a per-conversation cache, and is cut and stripped of control characters. Without an answer the decoy gives its scripted one.
- Chosen per client in the onboarding wizard and on the client page; set in Settings, AI. The evidence marks a page the model wrote.

**Breadcrumbs** ([docs](docs/breadcrumbs.md))

- Credential files the agent plants in the Documents or shared folder: FileZilla sites, a MySQL option file, an SMB credentials file, a Git credential store, a Redis URL. Each points at a protocol decoy, and each copy on each host has its own password. Using one is `breadcrumb-followed`, and the evidence names the host whose copy was read.
- `.rdp` connection files, and **edits in each user's profile**: a host entry appended to `~/.ssh/config`, command lines appended to bash, zsh and PowerShell history (signing in over SSH, MySQL, SMB, FTP or Redis), and PuTTY and WinSCP saved sessions (WinSCP's with its stored password) in signed-in users' registry hives. The agent records each change before making it and takes exactly that out on withdrawal, so a file returns byte for byte to what the user had. Nothing in a file marks the entry as bait.

**Decoy hosts and name poisoning detection** ([decoy hosts](docs/decoy-hosts.md), [name poisoning](docs/name-poisoning.md))

- An agent running as root (Linux, macOS) or as an administrator (Windows) claims up to 16 private IPv4 or unique local and global IPv6 addresses no device has (listener `decoy-host`):
  - it makes sure no device has each (ARP probes, or the system's own duplicate address detection for IPv6 and on Windows), adds it as a marked `/32` or `/128` and announces it;
  - it gives it up the moment another device claims or probes for it, and removes it on withdrawal or stop.
  - It reads ARP and IPv6 neighbour discovery from its own sockets on Linux, `/dev/bpf` on macOS and Npcap on Windows (without Npcap only connections are seen).
  - An ARP request or neighbour solicitation for a decoy address, or any connection to a decoy on one (even an empty port scan), raises `decoy-host-contacted` (medium).
- Every agent asks the LAN for bait names over LLMNR, NetBIOS and mDNS, every 10 to 20 minutes at random (listener `poison-watch`):
  - never for a name DNS resolves, or the host's own;
  - an answer raises `name-poisoning-detected` (high) with the poisoner's address. The agent only asks: it never connects to whoever answers.

**Tokens** ([docs](docs/canaries.md#file-tokens))

- File tokens to download and plant:
  - Word, Excel and PDF documents that call home when opened (`doc-token-opened`, high);
  - a QR code, a cloned-site script, a Windows folder, a sensitive-command monitor, a WireGuard profile and a MySQL dump;
  - a kubeconfig with its own decoy Kubernetes API (`k8s-honey-credential-used`, critical);
  - an email address answered by a new `canary-smtp` service, compose profile `email` (`email-token-received`, medium).
- Web app traps (`web_trap`, [docs](docs/web-deception.md)): decoy routes, a honey cookie and a hidden form field inside your own web application.
  - Reported by new middleware for Python (WSGI, ASGI, Django) and Node (Express), with a browser snippet for the field. Standard library and no dependencies respectively.
  - Rules: `web-decoy-route-hit` (medium), `web-honey-cookie-tampered` (high), `web-honey-field-filled` (low).
  - The packages are attached to each release with a signed `sdk-SHA256SUMS`.

**Research capture and payloads** ([research](docs/research.md), [payloads](docs/payload-fetching.md))

- Research capture, on by default, keeps whole sessions:
  - Cowrie's SSH sessions matched to the relayed connection exactly;
  - the agent's Telnet shell, and Redis, MySQL and FTP answering as open servers;
  - cleartext passwords encrypted, for `[research] retention_days` (30).
- An MSSP admin can reveal a password; every reveal is audited.
- `research export` writes it as JSON lines or CSV.
- The capture level is per deployment (**What decoys capture** on the client page) or organization-wide (`[capture] default`).
- **Files written to the SMB decoy.** Under research capture an agent's SMB decoy lets a guest connect to a share and write files (10 MB each at most). Each file goes to the manager in parts and is kept as a payload, raising `payload-retrieved`; nothing written is ever run.
- The fetch worker (compose profile `fetch`) fetches what an intruder tried to download, through a bundled Tor client by default, so the intruder's server never sees your address.
  - Refused for private and reserved addresses, including after a redirect; 10 MB and 30 s at most.
  - The file is kept gzipped, mode 0400 and unrun, hashed, typed and checked against URLhaus (and VirusTotal by hash, with a key).
  - It raises `payload-retrieved` (high) and reaches STIX as file and URL objects. An MSSP admin can download the sample.

**Source enrichment** ([docs](docs/enrichment.md))

- A new `enrich-worker` service, on by default, downloads open data into `${DF_HOME}/enrich` and profiles every source address locally: country and city (DB-IP Lite, CC BY 4.0), network (IPtoASN), hosting or Tor exit, and the open blocklists that list it (abuse.ch Feodo Tracker, CINS Army, blocklist.de, Emerging Threats, the Tor exit list; Spamhaus DROP is available but off). **No source address is sent to any lookup service.**
- Reverse DNS goes only through the fetch worker's Tor (`RESOLVE_PTR`, confirmed forward), so it needs the `fetch` profile; without it the name is shown as not looked up.
- An internal address is matched to the agent host that reports it, with the client and site.
- The profile is on the incident, the evidence, OCSF (`src_endpoint.location`, `autonomous_system`) and STIX. The console credits DB-IP wherever it shows a location, as its licence requires.

**Sources: one address across every client** ([docs](docs/sources.md))

- **Sources** lists every address the decoys saw, ranked, with filters by client, country, network and blocklist.
- A source's page shows where it is, its activity per client and day, incidents, decoys touched, ATT&CK techniques, user names tried (never passwords), tools, payloads, and related sources that share a password fingerprint, a tool, a /24 or a network. Every source address in the console links to it.
- A client's own people see only their own client's activity; an address their client never saw is 404.

**Insights** ([docs](docs/insights.md))

- The dashboard opens with insights for 24 hours, 7, 30 or 90 days, for all clients or one: headline figures against the period before (incidents, high and critical, hits, sources, mean time to acknowledge and resolve), findings over time by severity, an ATT&CK heat map, the kill chain, top sources, decoys and user names, a world map, hour-of-week activity, the share of sources no blocklist knows, new against returning sources, and cross-client campaigns.
- The same insights, for their own client, in the client portal. The monthly PDF report adds hits per day and the top sources.
- Every chart has a table view, for screen readers and for copying.

**Custom detections as YAML** ([docs](docs/detections.md))

- Detections in a Sigma-like YAML: match on protocol, action, credential, tool, session, HTTP request, actor, and the source's country, network, category, blocklists or being internal, with `contains`, `startswith`, `endswith`, `in`, `cidr`, `re`, `gte` and `lte`, `any` and `not`, and thresholds per source or host.
- Written in the console (**Detections**), checked with the line of each mistake, and backtested on up to 30 days before saving; or kept in Git: `deceptionfield detections validate DIR` for CI, `sync DIR [--prune]` and `export DIR`. Eight examples in `examples/detections/`.
- The worker runs them, never ingest, so a slow rule cannot slow intake. A regular expression is checked for catastrophic backtracking when saved and limited to 50 ms; one that runs out of time three times is turned off and audited.
- A custom detection's finding is an incident like any other: delivery, PSA, OCSF, STIX and reports.

**Playbook packs 1.0** ([docs](docs/playbook-packs.md))

- Fourteen packs by use case: ransomware early warning, AD lateral movement, credential theft and spraying, name poisoning, cloud key leaks, Kubernetes intrusion, web app attacks, AI agent misuse, insider data access, malware delivery, decoy tampering, document tokens, exposed-service scanning and cross-client campaigns.
- Each is a checklist on the incidents it applies to (ticked per incident, audited) and safe automation run once per incident: raise severity, notify, signed webhook, PSA ticket, tag, add a note, acknowledge low-severity noise, and quiet repeat notices. Rate-limited per client. **Nothing touches a client's systems.**
- Turned on for the organization or per client, in dry run first if you like, on **Playbooks**.

**Agent health** ([docs](docs/agent.md#health-and-status))

- Agents send their uptime, memory, free disk, clock, addresses and capture backend with every sync, once the manager says it takes them. Each agent has a page (**Status**, **Settings**, **Setup**), and the problems found (a decoy not serving, low disk, clock skew, a backlog, capture failing) show on it, in the agents list and in monitoring.

**Opt-in packet capture** ([docs](docs/packet-capture.md))

- **Off by default.** An MSSP admin turns it on per agent (audited). The agent then keeps its decoy ports' packets in memory (AF_PACKET on Linux, BPF on macOS, Npcap or the built-in pktmon on Windows) and after each hit sends the manager only that attacker's conversation with that decoy port, 30 s before to 60 s after.
- The manager checks every packet is to or from the hit's source, enforces a daily quota, keeps the capture encrypted in `${DF_HOME}/captures` for 14 days (`[capture] pcap_retention_days`), and gives an MSSP admin a pcapng download and a reassembled transcript, both audited. Others see only that a capture exists.
- Setup scripts for Linux, macOS and Windows, from the agent's **Setup** tab or the API, check the host and end with `deceptionfield-agent capture check`. The Windows script never installs Npcap silently: its free licence forbids it.

**Settings in the console** ([docs](docs/configuration.md#settings-in-the-console))

- A **Settings** page for MSSP admins edits everything the manager reads while it runs, by tab: public address and host names, single sign-on, capture and research, payload fetching, enrichment, AI providers, cloud connectors, destination profiles, threat-intel feeds, the report font, and the agent download base and sensor image.
- A value set in `manager.toml` (or the environment) still wins. It is shown locked, with where it comes from. Only `secret_file` and `[postgres]` stay on the host; the volume paths, the canary DNS zone and install-wide `[destinations]` are shown but set by the deployment.
- Secrets typed in the console (API keys, client secrets, webhook URLs, CA certificates) are stored encrypted under `secret_file` and never shown again. Every change is audited.
- A change reaches every manager and worker process within 10 seconds, without a restart; the few that need a service restarted say so.

**A second factor for every account** ([docs](docs/sign-in.md))

- Every local account signs in with a password and a second factor. There is no switch to turn this off. Single sign-on accounts use their identity provider's; API and MCP tokens are not affected.
- **Second factors:**
  - an authenticator app (TOTP);
  - a passkey (WebAuthn, through the `webauthn` package);
  - ten single-use recovery codes, shown once.
- **Enrolment:** the setup wizard enrols the first administrator's app as the account is made; everyone else enrols at their first sign-in. Until the factor is given, a password session reaches only the sign-in pages: the API answers 401 `mfa_required`.
- **Your account** (the username in the header) adds and removes factors and makes new recovery codes. **Settings, Sign-in** lists everyone's factors and lets an MSSP admin reset a lost one; `deceptionfield mfa-reset USERNAME` does the same on the host.
- Ten wrong codes lock the second step for 15 minutes. A test walks every route with a password-only session and fails if any answers.

**Working incidents as a team** ([docs](docs/console.md#incidents))

- **Assignment:** give an incident to anyone who can act on its site, or take it. The lists show the assignee and filter by it (to me, to nobody).
- **Notes:** notes on the incident, for the next analyst and the handoff packet. Playbook packs' notes land there too.
- **Mark source as expected:** from an incident, for a scanner or an audit, on its site or the whole client, for 24 h, 7 d, 30 d or until withdrawn. The incident resolves as Expected, and the address raises no finding there until the mark ends. The client page lists and withdraws marks.
- ATT&CK chips show each technique's name. The client list has a search box and severity and "something to look at" filters.

**One console** ([docs](docs/console.md#operations))

- **Operations** in the console replaces the manager's older server-rendered pages: the overview, fleet and delivery (with replay), deployments (manifest editor with preview and apply, reset, retire, rollback, scenario and exception simulations), trip tests and their trace, runtime settings with group rollout, Docker sensor enrolment, findings, observations, placements, site destinations and the STIX handoff. Each has an API under `/api/v1/operations/`, with the roles the pages had.
- The old addresses redirect permanently to their console pages, keeping the query string. A test fails if a new server-rendered page appears.

**Reachable tokens** ([docs](docs/reachability.md))

- `DF_PUBLIC_HOST=df.example.com` at install runs Caddy on ports 80 and 443 with automatic HTTPS from Let's Encrypt, serving only token paths, agent sync and agent downloads (`DF_PUBLIC_CONSOLE=1` adds the console). `DF_TUNNEL=1` with a token runs a Cloudflare named tunnel instead, with no open ports.
- **Settings, Reachability** has the public address, allowed names, trusted proxies and the canary link base and zone, and a self-test the worker runs over its own egress: the name resolves, the certificate is valid, a token path answers as this manager (a signed nonce, never a finding) and a public resolver reaches the DNS zone. Each failed check says what to fix.
- A token hit through a trusted proxy (the bundled Caddy and tunnel set theirs) is credited to the caller's address, not the proxy's.

**Easier to set up and to keep running** ([docs](docs/backups.md))

- The setup wizard has four steps: the mode is chosen with the administrator. Client onboarding has four too: the plan opens under the saved profile, and the kit can be skipped.
- **Finish setting up** on the client page lists what is left (plan, a reporting sensor, a canary token, alerts, the reachability self-test), each linked to the page that finishes it.
- **Daily backups** of the database and the manager's configuration and secrets by a new `backup` service, kept 14 days by default, with **Back up now** and a restore command.
- **Settings, Health and backups**: every service's heartbeat and version, pending migrations, disk space, the delivery queue, the certificate and the backups, with what to fix first. **Download diagnostics** gives a support bundle without secrets.

**Agents that keep up, and health with a memory** ([docs](docs/agent.md#automatic-updates))

- **Decoy-file opens on macOS.** The agent runs Apple's `eslogger` (macOS 13 and later, root and Full Disk Access) and reports opens of its decoys with the process, its pid and user (`file-read-macos`). The install command says how to grant Full Disk Access.

- **Automatic agent updates.** An agent older than the one its manager bundles fetches the new binary, checks its SHA-256 against the manager's list, swaps it in and restarts. It puts its previous binary back if the new one does not sync within 5 minutes or 3 starts, and says so; that version is not offered to it again. On by default; off for everyone in **Settings, Agents**, or paused per client from its Agents section.
- **Health history.** Every minute the worker records each change of a sensor, decoy listener, packet capture or destination. An agent's Status tab shows a 7-day strip and the changes.
- **Health notices.** A sensor silent, a decoy not serving or a destination failing for 5 minutes sends a notice to the organization's chat, email and webhook destinations (or the client's too, or none), and another when it recovers.
- **Reports by email.** Name an organization email destination in **Settings, Reports**, list recipients on a client's Reports section, and each scheduled monthly report arrives as a PDF.

**Sharing what the decoys saw, by pull only** ([feeds](docs/feeds.md))

- **Firewall blocklists.** Define lists in **Settings, Threat intel** (clients, lowest severity, days, size) and point a Palo Alto external dynamic list, a FortiGate threat feed or pfSense at `/api/v1/feeds/blocklist/<name>.txt` (also `.csv` and `.json`). Lists never hold private, documentation, own-host, trusted-proxy or expected addresses, nor any address listed under **Never list these addresses**.
- **MISP feed** at `/api/v1/feeds/misp/`: one event per incident with its source, user agents, URLs and payload hashes, a TLP tag and ATT&CK tags, and no client names.
- **Suricata rules** at `/api/v1/feeds/suricata.rules`: reputation rules for the addresses, and content rules for the attacks the decoys saw, in a sid range you choose.
- **Prometheus metrics** at `/api/v1/feeds/metrics`, and a Grafana dashboard in `deploy/grafana/`.
- **Feed tokens** read these and nothing else; a firewall that can only do HTTP Basic sends one as the password. Nothing is ever pushed.

**Microsoft Sentinel** ([docs](docs/notifications.md#microsoft-sentinel))

- A `sentinel` destination writes notices and records to a Log Analytics custom table through the Logs Ingestion API (a data collection endpoint and rule, an app registration with a client secret). Tested against a fake of Azure's endpoints.

**Session replay** ([docs](docs/session-replay.md))

- A research shell (Telnet, and SSH through Cowrie) records what the intruder saw and typed, passwords redacted, and the evidence plays it back with a speed control. **Download .cast** gives an asciinema recording. Off with **Settings, Capture and research, Record sessions for replay**.

**Campaigns** ([docs](docs/campaigns.md))

- **Campaigns** groups sources across every client that used the same client tool or tried the same password (by its keyed digest), however long the chain. Indicators shared by too many sources to mean anything are listed as common and link nothing. MSSP roles only.

**Checked by machines, written down for people** ([threat model](docs/threat-model.md))

- CI runs govulncheck on the five agent binaries, gosec, pip-audit, npm audit and Trivy (configuration and secrets), and fuzzes all 29 decoy parsers on every push. A release is held back by a fixable critical vulnerability in its image. OpenSSF Scorecard runs weekly.
- The agent is built with Go 1.27.5: govulncheck found 14 standard-library vulnerabilities (HTTP/2, TLS, X.509, JSON) in a build with 1.27.0. `agent/go.mod` pins the toolchain and the image build fetches it.
- New docs: a [threat model](docs/threat-model.md), [high availability and recovery](docs/high-availability.md), [scale](docs/scale.md) with a measured load test (`scripts/loadtest.py`: about 300 finding-raising events a second on 4 vCPUs), [AGPL-3.0 for MSSPs](docs/agpl-for-mssps.md) and [SUPPORT.md](SUPPORT.md). No third-party audit has been done; the docs say so.
- The demo shows a session to replay, a campaign across both clients, a worked incident, an expected source, health history and a blocklist.

**Trying it**

- `deceptionfield demo` and `DF_DEMO=1` at install: two demo clients whose hits raise all 33 rules, through the same paths real hits take, with made-up source profiles, three custom detections, six playbook packs (one in dry run), agent health with a failing capture, and one packet capture.
- `DF_PROFILE=research` adds the SSH honeypot and a sample plan for it; `DF_CAPTURE=standard` makes the whole install keep no cleartext or sessions.
- The README has a path for homelabs and researchers, security teams and MSSPs.

### Changed

- **Research capture is the default for every deployment, new and upgraded.** Before 0.2.4 no decoy kept a password's cleartext. Now protocol decoys and HTTP sign-ins on a research deployment do, encrypted, for 30 days. See Upgrading.
- `decoy-credential-tried` and `decoy-service-data` cover every protocol decoy, not only HTTP and TCP.
- The wire contract is version 4, and an event's detail is version 2. Older agents keep working: the manager sends them only what they serve, and they send version 1 details.
- The deployment editor (now **Operations, Deployments**) edits the manifest as YAML, so protocol decoys, decoy-host and poison-watch listeners are all written there.
- Signing in lands on the console (`/app/`); someone with only site roles lands on Operations.
- The sensor's ingress proxies a loopback SSH decoy port (19722, `DF_SSH_PUBLISH`), answered only when the plan has an SSH listener on 18722.
- `install.sh`, `deploy/` and the deployment kit's sensor image default to 0.2.4-rc.1.
- The dashboard leads with insights; the ranked client table follows them.
- Rule lookups go through one place, so a custom detection's rule reads like a built-in one everywhere.

### Not included

- **A credit-card token.** Use of a card number cannot be observed without a card issuer's cooperation; a token that never fires would be pretend.
- **A Kubernetes service-account token kind.** The kubeconfig token covers it: its bait token is the credential.
- **An `ntlmv1-observed` rule.** NTLMv1 in use is shown in the evidence of the finding it came with, and flagged as a weakness, instead of being a finding of its own.
- **A key file for the capture cipher.** Cleartexts are encrypted under a key derived from the manager's secret (`manager.key`), so it is backed up and rotated with it.
- **HPFeeds.** STIX/TAXII and the JSON lines export cover sharing.
- **Decoy replies from a hosted model.** What an intruder typed never goes to a provider someone else runs.
- **Coverage-score changes.** The new surfaces are shown but not scored yet, so no client's coverage moves.
- **SDKs on PyPI and npm.** The packages are release attachments.
- **Per-address lookups at third parties** (AbuseIPDB, GreyNoise, VirusTotal for addresses, Shodan). They would send every attacker address, and so every client's exposure, to someone else. Enrichment uses bulk open data only.
- **Response actions on client systems.** Packs never block at a firewall, disable an account or isolate a host.
- **Sigma import.** Sigma's log sources do not map to decoy events; the YAML is Sigma-like instead.
- **Packet capture on the Docker sensor, and of anything but decoy traffic.**
- **Pushing intel anywhere.** Blocklists, MISP, Suricata and metrics are pulled; nothing is sent to a MISP instance, a firewall or a sharing community.
- **Output in Cowrie's session replays.** Cowrie's JSON log holds what was typed, not what it answered, so an SSH replay shows the typing only.

### Known issues

Found by this release candidate's end-to-end testing. All fixed in [0.2.4rc2](#024rc2).

- Trusted proxies have no effect: the manager's web server drops `X-Forwarded-For`, so a hit through Caddy, a tunnel or another proxy is credited to the proxy's address. On a Compose install the list is also locked, because `compose.yaml` sets it.
- A destination profile or AI provider saved in the console can name a host file in a `*_file` field (MSSP admins only). Type secrets in; never enter paths.
- Saving the destination profiles again with their secrets retyped breaks destinations saved earlier; their notices stay delayed. Save each destination again afterwards.
- **Make new recovery codes** does not show the new codes, and the old ones stop working. An MSSP admin can reset the user's second factors.
- A client identifier of 50 characters leaves no room for a site name. Keep identifiers under 40 characters.
- An event dated in the future is accepted and holds its incident's last-seen time there.
- On a Compose install, decoy replies most likely cannot reach a self-hosted provider: the manager makes the call and has no outbound network. Decoys fall back to their scripted replies.

### Upgrading from 0.2.3

1. **Decide on research capture first.** After the upgrade every deployment captures for research unless you say otherwise. To keep 0.2.3's behaviour, add this to `manager/manager.toml` before restarting:

   ```toml
   [capture]
   default = "standard"
   ```

   Or switch single deployments to Standard on the client page afterwards. If you run decoys for clients, research capture keeps personal data (user names, passwords, commands) for 30 days: check it against your contracts and data-processing terms. [Research capture](docs/research.md) says what is kept and for how long.
2. Back up ([Configuration](docs/configuration.md#backup)), set `DF_VERSION=0.2.4-rc.1` in `.env`, then `docker compose pull`, run `migrate` and `docker compose up -d`. The migrations are 0035 (capture level), 0036 (payload fetch queue), 0037 (file tokens), 0038 (web app traps), 0039 (source profiles), 0040 (source indexes), 0041 (custom detections), 0042 (playbook packs), 0043 (packet capture), 0044 (console settings), 0045 (second factors), 0046 (assignment, notes, expected sources), 0047 (reachability self-tests), 0048 (heartbeats, backup requests), 0049 (agent update switch, health history, report recipients), 0050 (SMB upload parts), 0051 (decoy replies), 0052 (decoy personas) and 0053 (blocklists, feed tokens, the Sentinel destination type).
3. Update `ingress.conf` and `compose.yaml` from the release's `deploy/` if you want the loopback SSH decoy port; nothing else needs them.
4. **Payload fetching stays off on an upgraded host.** To turn it on:
   - create `samples/` and give it to the container user (`sudo chown 10001:10001 samples`);
   - add `COMPOSE_PROFILES=fetch` to `.env`, then `docker compose up -d`;
   - turn on **Settings, Payload fetching, Fetch payloads** (or add `[fetch]` with `enabled = true` to `manager/manager.toml`).
5. Enrolled agents keep running and keep their decoys. To serve protocol decoys, decoy hosts and the poison watch, replace the agent binary with this release's. An agent says what it serves, and the manager waits for that.
6. **Every account sets a second factor at its next sign-in**, the administrator included: have an authenticator app or a passkey ready. If an administrator is locked out, run `docker compose run --rm manager --config /config/manager.toml mfa-reset USERNAME` on the host.
7. **Enrichment and packet capture need two new directories.** Create them and give them to the container user, then take the release's `deploy/compose.yaml` (the `enrich-worker` service and the `captures` volume):

   ```bash
   mkdir -p enrich captures && sudo chown 10001:10001 enrich captures
   ```

   The `enrich-worker` downloads its data on its first run, so profiles appear a few minutes after start. To keep enrichment off, set `[enrich] enabled = false`. Reverse DNS needs the `fetch` profile.
8. **Backups.** Take the release's `compose.yaml` and `backup.sh` into `DF_HOME`, create the folder and give it to the container user, then start the service:

   ```bash
   mkdir -p backups && sudo chown 10001:10001 backups && docker compose up -d backup
   ```

9. **Behind your own reverse proxy**, token hits were credited to the proxy's address. Listing the proxy under **Settings, Reachability, Trusted proxies** is meant to credit the caller, but does not work in this release candidate (see [Known issues](#known-issues)); until it is fixed, let token traffic reach the manager without a proxy if source addresses matter.
10. Bookmarks of the older pages keep working: they redirect into the console. Scripts that scraped those HTML pages must use `/api/v1/operations/` instead.
11. Packet capture stays off for every agent until you turn it on. Agents need this release's binary to capture; run the setup script from the agent's **Setup** tab first.
12. **Agents update themselves from this release on**, but only agents of this release do: replace 0.2.3 agents by hand once (step 5). To hold them at their version, turn off **Settings, Agents, Update agents automatically** before upgrading the manager, or pause it per client.
13. Email tokens need `DF_CANARY_DNS_ZONE`, an MX record and `COMPOSE_PROFILES` with `email`; the web app trap needs the manager reachable from the application at its public URL.
14. **Give Cowrie its own identity.** Take `cowrie-persona.sh` and `compose.yaml` from the release's `deploy/` into `DF_HOME`, then run `sh cowrie-persona.sh cowrie.env` there and `docker compose up -d cowrie`. Until then Cowrie answers with its stock host name and versions. Agents and the Docker sensor's other decoys take their identities from the manager at their next sync; each sensor's decoys then claim new versions and names, which a client's own monitoring of the decoys may notice once.

## 0.2.3

A hotfix release for 0.2.2. No database change and no new agent behaviour: upgrade the manager image, and enrolled agents keep running as they are.

### Fixed

- **Windows install and RMM scripts.** On a host with no scheduled task from an earlier agent (most hosts), the script wrote two errors to stderr, `Disable-ScheduledTask` and `Stop-ScheduledTask` with `The system cannot find the file specified`, which most RMMs report as a failed job although the agent was installed. The script also recorded a task as disabled that it never disabled, so a failed install could try to restore a task that did not exist. The `*-ScheduledTask` cmdlets come from a script module that does not inherit the script's `$ErrorActionPreference`; every call now passes `-ErrorAction Stop` (as `-ea 1`, which keeps the one-line command under the 8,191-character `cmd.exe` limit), and only a task this run disabled is stopped. Install commands and RMM scripts generated by a 0.2.3 manager have the fix; generate them again for a host you have not deployed yet.
- **CI.** The Windows trip test is green again (it failed on the fix above), and the console's browser journey waits for the agent it started to exit before removing its state directory, which failed intermittently with `ENOTEMPTY`.

### Changed

- Dependabot no longer proposes a major Django version: `pyproject.toml` holds Django to the 5.2 LTS, and such an update could not resolve.
- `install.sh`, `deploy/` and the deployment kit's sensor image default to 0.2.3. The public snapshot script names its commit after the version in `pyproject.toml`.
- The README has CI and release badges, an upgrade section and a link to this changelog.

### Upgrading from 0.2.2

Set `DF_VERSION=0.2.3` in the install directory's `.env`, then `docker compose pull` and `docker compose up -d`. Running `migrate` is harmless and applies nothing.

## 0.2.2

Released 2026-12-19.

### Added

**Install and releases**

- A published image. The release workflow builds the manager image for linux/amd64 and linux/arm64, pushes it to `ghcr.io/ahmadjehad2000/deceptionfield`, signs it with keyless cosign and attaches a CycloneDX SBOM and build provenance. The install is one command; see [Install](docs/install.md).
- The installer checks the image's signature when cosign is installed, on the exact digest it pulled, and installs nothing if the check fails. `DF_VERIFY=1` refuses an install without the check, `DF_VERIFY=0` skips it, and `DF_COSIGN` names the cosign program.
- Each GitHub release carries the agent for five platforms with `agent-SHA256SUMS`, the wheel, the source archive and the SBOM with `SHA256SUMS`, `install.sh`, and a cosign bundle for each list and for the installer. The agent binaries are the ones inside the image. The release workflow installs from the image it has just pushed, with the signature check required, before it attaches anything.
- CI runs the trip test (a real manager on PostgreSQL, the agent built for the runner, a decoy touched, the finding and its incident read back from the API) on Linux, Windows and macOS on every push, next to the installer test against the image it builds.

**Evidence**

- `GET /api/v1/findings/{id}/evidence`: what a finding was raised on, as typed facts for each kind of decoy and tripwire. The console's incident page shows it in an evidence panel, with a download of the handoff packet. See [Finding evidence](docs/api.md#finding-evidence).
- A decoy keeps what the source sent, so an incident shows what the intruder did. An HTTP decoy keeps the request (path, query parameter names, seven headers, the size, SHA-256 and a 256-character excerpt of the body) and the user name of a sign-in tried by HTTP Basic authentication or a posted form. A TCP decoy keeps the first bytes the client sends (excerpt, hex, SHA-256, sizes and duration); an SSH decoy the client's version line. A password is never stored: the agent sends only its length and 8 hex digits of its SHA-256, and the manager stores those under a key of its own, so a repeat of one guess is recognisable and nothing stored can be tested against a word list. Excerpts are redacted on the agent and again on the manager. Everything is bounded on the agent and again on the manager; see [What a decoy keeps](docs/agent.md#what-a-decoy-keeps).
- Two rules: `decoy-credential-tried` (high) for a sign-in tried on a decoy and `decoy-service-data` (low) for data sent to a TCP decoy. A connection that sends nothing raises nothing, as before. A request with a method other than GET or HEAD is still refused with 405 and is now recorded. An automation exception with the reason `scheduled scanner` covers both rules for its address on every listener of the sensor.
- A honey LLM key's hit keeps the model asked for and the number of messages and tools, never a message. A decoy agent's task keeps the size of its message. An AWS hit keeps who CloudTrail says called; an Entra hit the sign-in's location and device.
- The handoff packet and observation records carry what a decoy kept. A notice's OCSF finding names the user name tried (`evidences[0].actor.user.name`) and the model asked for.
- Migration `0034_observation_detail` adds one nullable column. Agents and sensors older than 0.2.2 keep working and send no detail; a 0.2.2 agent sends none to an older manager.

**Integrations**

- `ca_file` on the `splunk_hec`, `elastic` and `webhook` profiles, for a destination whose certificate comes from a private authority. A certificate that fails its check reads `Destination certificate not trusted` in the delivery log, for every destination type.
- `framing = "newline"` on the syslog profile, for a Splunk TCP input and a Wazuh manager.
- A live-test harness (`tests/live/`): a local stack of vendor software (Splunk, Elasticsearch, OpenSearch, syslog-ng, rsyslog, Wazuh, Postfix, a Samba domain controller) and tests that run against a real account when its variables are set.

### Changed

- Every database object carries the product's name: tables, sequences, indexes, constraints, triggers and the application label are `deceptionfield_*` (indexes and triggers the models name themselves are `df_*`). See the upgrade notes below.
- In an incident's `timeline`, `evidence` is now the path of the finding's evidence in the API (`/api/v1/findings/<id>/evidence`); it was the path of an HTML page. Each entry also has `canary` and `token`. An incident has `client_name`, and a canary hit names its `incident`.
- A token's label and identifier are no longer given to a reader whose strongest role on the site is viewer (the client portal): they are null in a finding's evidence, in an incident's timeline, on the observation page and in the handoff packet, and such a reader does not get who an AWS log event's caller was.
- The handoff packet downloads as `INC-<incident>-finding-<id>-handoff.json`, and its schema id is `deceptionfield.handoff/1`.
- Finding references read `DF-<id>`, in the manager pages and the handoff packet.
- Splunk HEC events carry `host`, the manager's hostname.
- An Elasticsearch cluster that refuses a whole bulk request (a wrong or under-privileged key) rejects the records with `Bulk HTTP <status>`, where the delivery log shows it and a replay sends them again once the key is right. The console's test of a cluster whose index does not exist yet reads `Reachable; the first record creates the index`.
- A cloud connector records every readable record of a poll, counts each record it cannot read, and shows the poll as `failing: Provider answer malformed` until a clean one.
- The design tokens are `--df-*` CSS custom properties.
- A decoy web listener's session cookie is `df_session`, and the commissioning check marker is `df_check`.
- The CLI reads a new user's password from `DF_NEW_PASSWORD`.
- `deceptionfield-verify-update` expects `deceptionfield-<version>` file names for every version.
- The package description, the supported-versions table and the roadmap describe the current product.

### Fixed

- Windows file-open detection. The agent's Security-log reader now asks for events before it first waits, so opens of a decoy file are reported. The agent reports `watching` only after the log has delivered a read the agent made itself, and reports `unavailable` with a reason otherwise.
- A Windows agent whose watcher was still starting sent a sync report the manager refused; the report now carries a reason only with `unavailable`.
- Autotask: a ticket is created with the required `dueDateTime` and a note with `ticketID`; a refusal that Autotask returns as HTTP 500 with an `errors` list is a rejection and is no longer retried; the search for an incident's ticket uses `contains` on the marker's text.
- HaloPSA: the search for an incident's ticket uses `search_summary` with paging.
- Slack: a long incident title is cut to fit a section block's 3,000 characters, never inside an escape. Opsgenie: `description` is capped at 15,000 characters.
- Email: the `Date` header carries `+0000`.
- The Active Directory forwarder writes event times with the invariant culture, so a domain controller with other regional settings posts usable events.

### Removed

- The alternative command names and the alternative config variable from before the product was renamed. Use `deceptionfield`, `deceptionfield-verify-update` and `DECEPTIONFIELD_CONFIG`.
- Files of earlier internal releases that were not part of the product.

### Upgrading from 0.2.1

1. Back up the database and the state directories ([Configuration](docs/configuration.md#backup)).
2. Stop the stack, and set `DF_IMAGE=ghcr.io/ahmadjehad2000/deceptionfield` and `DF_VERSION=0.2.2` in the install directory's `.env` (or build the 0.2.2 image from a checkout, as before).
3. Run `migrate` once with the new image, then start the stack:

   ```sh
   cd ~/deceptionfield
   docker compose down
   docker compose pull manager
   docker compose run --rm manager --config /config/manager.toml migrate
   docker compose up -d
   ```

`migrate` renames the existing database objects in place the first time it runs on a 0.2.1 database: every table, sequence, index, constraint, trigger and trigger function, and the application's rows in Django's migration and content-type tables, in one transaction and before anything else is applied. No row is rewritten, and a failure leaves the database as it was. The command prints how many objects it renamed; running it again renames nothing. `setup` runs the same step.

A 0.2.1 image cannot run against an upgraded database: it looks for the tables under their former names. To go back to 0.2.1, restore the backup from step 1; do not run 0.2.1's `migrate` or `setup` against an upgraded database.

Enrolled agents and sensors keep their credentials and keep reporting. A 0.2.1 agent sends no request detail; replace it with the 0.2.2 binary to get it, and for file-open detection on Windows.

Three things do not carry over: a decoy web session that is open during the upgrade starts again, a commissioning check link issued before the upgrade must be issued again, and a saved link or search for a finding by its old reference must use `DF-<id>`. API clients that read `timeline[].evidence` or a token's label as a viewer should read the changes above.

## 0.2.1

- First public release: the multi-tenant manager and console, the Go agent and the Docker sensor, canary tokens, cloud, identity and AI-agent tripwires, incidents with notifications and PSA tickets, monthly client reports, usage metering, optional AI summaries and the MCP server.
