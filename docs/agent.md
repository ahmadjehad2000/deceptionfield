# Agent

The agent is a single static Go binary, `deceptionfield-agent`, with no dependencies beyond the standard library. In network mode it enrols with the manager, serves the decoy listeners the manager assigns to it, and ships what it sees back as events. It plays the same part as a sensor and appears in the console as one, in the group `agent`. Since 0.2.4 it serves [SSH decoys](protocol-decoys.md#ssh) itself; the Python sensor relays them to Cowrie.

Endpoint mode (decoy files) is described in [Endpoint mode](#endpoint-mode-decoy-files). On Windows the agent runs as a native service ([The Windows service](#the-windows-service)). Fleet-wide deployment from an RMM is described in [Deploy with an RMM](rmm.md). Registry decoys are a later phase.

## Get a binary

Release assets are named `deceptionfield-agent-<os>-<arch>[.exe]` for `windows-amd64`, `linux-amd64`, `linux-arm64`, `darwin-arm64` and `darwin-amd64`. Each release also carries `agent-SHA256SUMS` and its cosign bundle, `agent-SHA256SUMS.cosign.bundle` ([Verify a release](install.md#verify-a-release)). Once the maintainers publish a release key (`keys/release.pub`), it also carries `agent-SHA256SUMS.sig`, an Ed25519 signature over the checksum file made with that key; until then it does not ([keys/README.md](../keys/README.md)). The manager's own `SHA256SUMS` is a different file and does not list the agent.

From source, with Go installed: `cd agent && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=1.2.3" -o deceptionfield-agent ./cmd/deceptionfield-agent`. `main.version` takes the release tag without the leading `v`: tag `v1.2.3` builds version `1.2.3`.

## Enrol and run

1. A client admin issues a token: `POST /api/v1/clients/{slug}/enrollment-tokens` with body `{"site": "..."}`. The response is 201 with `{token, site, expires, ...}`. The token starts with `dfe_`, works once and expires after 24 hours. A fleet token (`"kind": "fleet"`) works for 1 to 1000 machines and 1 to 30 days instead; see [Deploy with an RMM](rmm.md#the-fleet-token). The manager stores only its SHA-256 digest.
2. On the endpoint: `deceptionfield-agent enroll --manager URL --token TOKEN [--dir DIR] [--bind ADDR] [--force]`. Prefer the environment variable `DF_ENROLL_TOKEN` to `--token`: a command-line argument is visible in process lists, shell history and RMM job logs. `--bind` takes an IP address; the default `0.0.0.0` listens on every IPv4 address and `::` on every IPv6 address. Enrolment waits up to 30 seconds for the manager.
3. Start it: `deceptionfield-agent run [--dir DIR]`. `deceptionfield-agent version` prints the version.

`enroll` refuses a directory that is already enrolled unless you pass `--force`. Stop the running agent first. With `--force` the old spool is moved to `spool.replaced-<UTC timestamp>` and the command prints how many queued events were set aside; they belong to the old sensor and the manager would reject them. `--force` does not touch the old sensor on the manager: it stays active with a valid credential until you retire it or revoke its credential in the console.

Use an `https://` manager URL. Over plain `http://` the enrolment token and the sensor credential cross the network in clear text.

Windows Defender Firewall blocks inbound connections to a new listener by default, and on an interactive desktop it prompts on the first run. Allow inbound TCP on the decoy ports (18721 for the default plan) for `deceptionfield-agent.exe`, or the decoys are never reached.

Enrolment creates a sensor from the host name (lowercased, non-alphanumerics become `-`, at most 50 characters, a numeric suffix on collision) and applies the client's saved plan, which includes an HTTP listener on port 18721.

## Install from the console

The onboarding wizard's Install step has the agent chosen already (an RMM script and the Docker sensor are the alternatives). **Get the install command** issues an enrolment token and shows one command per OS in tabs: Linux, macOS and Windows. The token is shown once and held only in memory for that visit; leaving the page and asking again issues a new one, and the earlier one stays unused until it expires or is revoked.

- Linux and macOS: a `bash` command that reads its script from a quoted heredoc, so it works from any login shell and the token is never in a process command line. It downloads the binary for the host (amd64 or arm64), checks it against a pinned SHA-256, enrols, and only then installs the binary and registers the supervisor (systemd on Linux, launchd on macOS). A rejected token leaves an existing install untouched. Every command first checks the state directory: an already enrolled host prints `already enrolled` and exits 1 without downloading anything. Run it as root.
- Windows: the console shows a readable PowerShell script to paste into an elevated PowerShell (the token is in `$env:DF_ENROLL_TOKEN` in that process only) and, as an alternative, a one-line `powershell -EncodedCommand ...` for tools that need one line. The one-liner is visible to process auditing, so prefer the script. The supervisor is the `DeceptionfieldAgent` Windows service ([The Windows service](#the-windows-service)); a host still running the earlier scheduled task is moved to it. Long manager or download URLs can push the one-liner past cmd.exe's 8191-character line limit; then the Windows tab shows the script alone and says why there is no one-liner (paste the script, or shorten the URLs). The Linux and macOS commands are unaffected.
- The binaries come from the manager at `/agent/download/<name>` (GET and HEAD, fixed names only), served from the agent directory of the image. The pinned sums come from the `SHA256SUMS` in that directory, which the Docker build produces from the binaries it builds. If the directory or its `SHA256SUMS` is incomplete, the console says so and offers no command: place the five binaries and `SHA256SUMS` there, or use the Docker sensor. The optional manager config key `agent_download_base` makes the commands download from another base URL (for example a mirror); the sums still come from the manager's `SHA256SUMS`, so the mirror must serve the same bytes. The agent enrols against `public_url`, or the address of the request.
- The command starts the agent under the supervisor; the same screen says when it has connected and shows the address to open to test it. The sensor is named after the host, and it appears in the client's Agents tab with its version, OS, mode and capabilities.

**Revoke.** The client page lists the client's enrolment tokens (kind, uses, and state unused, used, active, exhausted, expired or revoked; never the token) and can revoke an unused or active one. A token's state is stored explicitly and changes only through guarded transitions, one table per kind: a single token goes `unused` to `used` or `revoked`; a fleet token goes `unused` to `active` or `revoked`, and `active` to `active`, `exhausted` or `revoked`. `expired` is derived at read time for unused and active tokens. A token that has already expired can still be revoked. An enrolled agent is revoked from the same page, which replaces its credential so its next sync is refused with 403 (see Behaviour), and also retires the sensor, so it leaves the live Agents table and no longer counts as live.

**Install options.** Set these in the shell before pasting the command (`export NAME=value`; in PowerShell `$env:NAME='value'`):

| Variable | What it does |
|---|---|
| `DF_AGENT_BIND` | The one IP address the decoys listen on, instead of all |
| `DF_AGENT_CA_FILE` | A PEM file with your private certificate authority ([below](#a-private-certificate-authority)). Linux and macOS |
| `DF_AGENT_CA_ONLY=1` | Trust no other authority for the manager ([below](#a-private-certificate-authority)) |
| `DF_AGENT_NAME` | A name of your own for the program, its service and its folders ([below](#a-name-of-your-own)) |
| `DF_AGENT_PROFILES=1` | Linux: let the agent write in users' home folders, for bait in shell histories and SSH configs ([below](#the-linux-service)) |
| `DF_AGENT_UNCONFINED=1` | Linux: run the service as root without limits, as before 0.2.4 |

**From a script, without a console account.** On the manager's host:

```sh
docker compose run --rm manager --config /config/manager.toml enroll-token acme acme-hq --out - > agent.token
```

makes an enrolment token for the site `acme-hq` of client `acme` and prints it on standard output only (`--out FILE` writes a new file that its owner alone can read). `--fleet N` allows N machines and `--days D` sets how long it lasts; `--starts-with nothing` or `--starts-with plan.yaml` says what its agents serve first; `--group G` puts them in a group. Hand the token to `deceptionfield-agent enroll` in `DF_ENROLL_TOKEN`, not on its command line. The console's token list and the audit log show who made it, for example `cli:root`.

**Test-only overrides.** The commands also read `DF_AGENT_BIN_DIR`, `DF_AGENT_STATE_DIR` and `DF_AGENT_SKIP_SERVICE=1` from the environment of the shell that runs them. They exist so the end-to-end tests can install into a scratch directory without root and without a supervisor; do not use them in production. The test launcher also has `DF_E2E_PLAN_PORT` and `DF_E2E_AGENT_DIR` (`console/e2e/support/manager.py`), which exist nowhere in the product. A sample of the generated Windows script for linting: `uv run python -m deceptionfield.agentkit --sample windows`; `--samples DIR` writes every RMM script and the install commands' scripts.

**What it starts with.** By default an agent serves the client's plan as soon as it enrols: its port opens and its files are written. On a production host you may want to decide that first. **Change** on the wizard's Install step (`start` in the [API](api.md)) offers *Nothing*: no port opens and no file is written until you aim something at that agent, or give it a manifest; items for every agent pass it by. *A manifest of its own* gives it the manifest you paste, checked when you create the token. **Group** puts the agents of a token in a group that bait can be aimed at.

## The Linux service

The agent is the program on the host that is meant to be attacked, so its systemd service may do what its decoys need and nothing else. `systemd-analyze security` rates it 3.1 (OK); a plain root service is 9.6 (UNSAFE).

- **It writes** in its state folder, in its own program folder (`/usr/local/lib/deceptionfield-agent`, for updates; `/usr/local/bin/deceptionfield-agent` is a link to it), and where decoy files go (`/srv/share` and your `shared_dir`). The rest of the host is read-only to it.
- **Its network decoys run in a process of their own, without any right.** See [below](#the-decoys-own-process).
- **It keeps seven capabilities**, and can gain none: `CAP_NET_BIND_SERVICE` (ports below 1024), `CAP_NET_RAW` and `CAP_NET_ADMIN` (packet capture, decoy hosts), and `CAP_SYS_ADMIN`, which Linux requires to see who opens a file.
- System calls, address families, memory (1 GB) and tasks (512) are bounded; kernel settings, modules, devices and namespaces are closed to it.
- **Users' home folders are read-only.** Bait in shell histories, SSH configs and saved sessions needs to write there: install with `DF_AGENT_PROFILES=1`. Without it the agent does not offer to place such bait, and the console does not send it any.

```sh
deceptionfield-agent service install [--dir DIR] [--profiles] [--unconfined]
deceptionfield-agent service start | stop | uninstall
```

### The decoys' own process

What an intruder talks to is a separate process (`deceptionfield-agent work`), which the agent starts and watches over. Before it reads a byte from the network it gives up root for a user number nobody has, every capability, and its view of the disk: it sees an empty folder. The agent opens the ports in the plan and hands them over; the process cannot ask for any other. It can send the agent what a decoy has to say, and is cut off when it says anything else. If it ends, the agent starts it again with the same plan and certificates.

- On **Windows** it runs as LOCAL SERVICE with every privilege removed, at low integrity, and may start no other program. On **macOS** it is as on Linux.
- **It opens no connection of its own** (Linux, from 0.2.7). A filter in the kernel refuses it every new socket, so that a decoy somebody took over is no way into your network: it only answers whoever came to it. What is left: a decoy that speaks UDP (SNMP, SIP) can send packets from its own port, so keep a firewall around a server that has nothing but decoys. On Windows and macOS there is no such filter. The **Status** tab shows **Connections by its decoys**.
- Two things stay in the agent because they need its rights: the addresses of [decoy hosts](decoy-hosts.md), and the watch for [name poisoning](name-poisoning.md). Decoy files do too: they are the agent's own work.
- The **Status** tab says **Decoys**: *In a process without rights on the host*, or why not. **A Linux service installed before 0.2.7 does not allow it**: run `sudo deceptionfield-agent service install` once on the host. Until then its decoys run with the agent's rights, and the agent's page lists that as a problem. A service file of your own needs the capabilities `CAP_SETUID`, `CAP_SETGID` and `CAP_SYS_CHROOT`, and the call `chroot` in its `SystemCallFilter`.
- `"apart": false` in `agent.json` keeps the decoys in the agent, should a host need that.

**An agent installed before 0.2.7** updates its program by itself, but not its service. Run `sudo deceptionfield-agent service install` once on the host: it keeps the enrolment, moves the program to a folder of its own, and restarts with the limits. If bait is in users' profiles already, it may go on writing there, so that the bait can be taken off again. The **Status** tab shows **Service**: *Limited to its decoys*, or *Root without limits*. Run it again after you change `shared_dir`.

`service uninstall` stops the service and removes its unit; the enrolment and the program stay.

**An agent that stands still** is killed and started again after 30 seconds, from 0.2.7 on. That matters for decoy files: the system asks the agent before one opens, so without this, whoever opens it would wait for as long as the agent stands still. A service from before 0.2.7 gets this when you run `service install` once more. In a service file of your own, add these lines under `[Service]`:

```ini
WatchdogSec=30
WatchdogSignal=SIGKILL
NotifyAccess=main
```

## What this machine allows

Whoever runs the manager decides what its agents do. The owner of a machine can set limits which no manager can lift, not even one in an intruder's hands. Add them to `agent.json` in its [folder](#files) and restart the agent:

```json
{
  "manager": "https://deception.example.com",
  "bind": "0.0.0.0",
  "limits": {
    "ports": ["22", "445", "8000-8999"],
    "packet_capture": false,
    "passwords": false,
    "web_content": false
  }
}
```

| Key | What it does | Without it |
|---|---|---|
| `ports` | A decoy may listen on these ports only. `[]` allows none | Any port |
| `packet_capture` | `false`: never, also when it is switched on in the console | As the console says |
| `passwords` | `false`: the text of a password tried here never leaves the machine, nor do recorded sessions and files written to a decoy. The manager gets a fingerprint and still recognises a planted password | As the [capture level](research.md) says |
| `web_content` | `false`: no web page that the manager wrote, such as a sign-in page for your own staff. Decoys that bring their own pages stay | Allowed |

- A decoy that the limits leave out is shown as not served, with *This machine's owner does not allow it*. The **Status** tab lists the limits under **Forbidden by this machine**. They can be changed on the machine only.
- **A limit spelled wrong stops the agent**, with the reason in its log: it does not guess what you meant to forbid.
- The limits also apply to the plan an agent has kept from before, and they stay when you enrol it again with `--force`.
- An agent from before 0.2.7 ignores them. Think of it before you put an older one back.
- `"reach": false` refuses [reach checks](monitoring.md#check-reach), and `bind` says on which address decoys may listen.

## One credential, one machine

An agent proves who it is with a credential in its folder. Somebody who copies it could report in its name, so the manager watches for that. Each run of an agent has a number that is in its memory only. When an earlier run talks again, after another has begun, two use the credential:

- The agent's page says so in red, and the organization's chat, email and webhook destinations hear of it at once (*The credential of web-02 is used by two agents at once, from 10.0.0.5 and 10.9.9.9*), as do the places that keep [health records](monitoring.md#health-records). One request of the other is enough.
- Then **revoke** the agent, find out who read its folder, and enrol it again with a new token. If you copied a whole machine yourself, enrol the copy with `--force`.
- Restarts, updates, a version put back and a new address raise nothing. The **Status** tab lists the last addresses under **Reports from**. Behind a proxy that hides who calls, the address is the proxy's.
- What it does not see: two agents from before 0.2.7, a copy used only while the real agent is off, and somebody who reads the running agent's memory.

## Silence

An agent reports every 5 seconds. After 90 seconds without a report it is late, and after 15 minutes that is a failure. On the agent's page, **Silence** sets another time for one agent, from 5 minutes to 24 hours: more for a laptop that sleeps, less for a machine that matters. With a time of its own, being late sends no notice, and the failure sends one at once.

**An agent that is stopped in order says goodbye.** The manager then says *was stopped on its host* instead of that it has not reported. A notice goes out all the same, since an intruder may be the one who stopped it. A reboot is over before one is due.

## The machine's own log of hits

Alerts come from the manager. So that whoever takes the manager over cannot keep an intrusion to themselves, an agent can write each hit on its own machine too, or send it to a syslog server. Add one line to `agent.json` and restart the agent:

```json
"log_hits": "system"
```

| Value | Where each hit goes |
|---|---|
| `"system"` | Linux: the system's log, among the security messages (`authpriv`), which not every user may read. Windows: the Application event log. macOS: the system's log |
| `"udp://10.0.0.5:514"`, `"tcp://..."`, `"tls://..."` | A syslog server, one line each. `tls` trusts the system's authorities and the agent's own `ca_file` |

```json
{"schema":"deceptionfield.hit/1","kind":"hit","run":"4aac9c5b","n":2,"at":"2027-01-01T11:12:59Z","id":"7d2cd5c3-...","decoy":"endpoint","protocol":"file","peer":"127.0.0.1","action":"read","outcome":"opened","file":"/srv/share/salaries.txt","actor":{"user":"j.doe","process":"cat","pid":21621}}
```

- **The manager has no say in it.** It learns only that there is such a log, not which server, and cannot switch it off.
- **When a plan takes decoys away**, that is a line of its own (`"kind":"plan"`), as it is the first thing an intruder on the manager would do.
- **Nothing gets lost unnoticed.** `n` counts the lines of one `run`. At most 1,000 lines wait for a server that is away, and at most 3,000 a minute are written; the next line says how many are missing (`lost`).
- **No password is in it**, nor a fingerprint of one. The name tried is.
- Who can read the log learns that there are decoys on this machine, and which.
- A value that means nothing stops the agent, with the reason in its log.

[Rules for Wazuh](wazuh.md#without-the-manager) come with the release.

## A private certificate authority

When the manager's certificate comes from your own authority, give the agent its PEM file: `DF_AGENT_CA_FILE=/path/ca.pem` for the install command, or `--ca-file` for `enroll`. The agent keeps a copy in its state folder (`ca_file` in `agent.json`) and trusts it for the manager, updates and uploads, besides the system's authorities. To change it later, replace `ca.pem` and restart the agent. On Windows, import the authority into the machine's *Trusted Root* store before installing: the download uses that store, and so does the agent. The Docker sensor takes `ca_file` in `sensor.toml`, a path beside that file.

**No other authority.** Besides yours, the system's authorities go on counting, and there are many. Whoever gets one of them to sign for your manager's name, or adds one to the machine, can stand between agent and manager. With `DF_AGENT_CA_ONLY=1` for the install command, `--ca-only` for `enroll`, or `"ca_only": true` in `agent.json`, only the authorities in your file count for the manager. Updates may still come from elsewhere by any authority, as their signature proves what they are. Before your authority's certificate ends, put the old and the new one in the file together: an agent that trusts neither cannot be reached any more.

## A name of your own

Someone with root on a host sees `deceptionfield-agent` in the process list and knows at once. `DF_AGENT_NAME=node-metrics` names the program, its service and its folders that instead: `/usr/local/lib/node-metrics`, `/etc/node-metrics`, `node-metrics.service`. The unit's description says no more than the name, and the log goes to `agent.log` in the state folder, not to the journal. A name is 3 to 32 lower-case letters, digits and hyphens. One that a service on the host already has is refused before anything is installed. Updates keep it. On Windows, set `DF_AGENT_BIN_DIR` and `DF_AGENT_STATE_DIR` as well, for the folders.

- **It stops a glance, not an inspection.** The program's own text still says what it is, and `agent.json` names the manager.
- **Tell your colleagues.** An unknown service running as root is what they are taught to report. The console lists the agent by its host name whatever you call it.
- An agent that is already installed keeps its name; to change it, uninstall it and enrol again.

## The Windows service

On Windows the agent runs as the service `DeceptionfieldAgent` ("Deception Field agent"), which administrators and RMMs can see, stop and restart. It is part of the agent binary (no wrapper) and is managed with:

- `deceptionfield-agent service install [--dir DIR]`: registers the service, or updates an existing `DeceptionfieldAgent` in place, to run this executable as `"<exe>" service run [--dir "DIR"]`. Without `--dir` the service uses the default state directory. It needs an elevated prompt.
- `deceptionfield-agent service start`, `service stop` and `service uninstall`. Start waits up to 30 seconds for the service to run and, if it stops again, points at `agent.log`; stop waits up to 30 seconds; uninstall stops the service first, and an absent service is not an error.
- `service run` is the entry point the service control manager calls; it is not in the usage text. Started from a console it refuses ("use run in a console").

The service runs as LocalSystem, starts automatically (delayed start), and has recovery actions: restart after 1 minute, three times, then every 5 minutes, with the failure count reset after a day. Recovery applies also when the agent exits on its own without crashing (failure actions on non-crash): an agent that stops without being asked reports a failure, so it is restarted. Stop and shutdown cancel the agent and report `stop_pending` with a 20 second wait hint, renewed while the agent shuts down.

The service's state moves only through one table: `stopped` to `start_pending` to `running` to `stop_pending` to `stopped` (a stop during start goes straight to `stop_pending`; an agent that exits goes to `stopped`).

**`agent.log`.** The service has no console, so its log lines go to `agent.log` in the state directory. Before a write would take it past 10 MiB it is renamed to `agent.log.1` (replacing the previous one) and a new `agent.log` is started; if that rename fails, `agent.log` starts again empty. It is created at the first line logged. If it cannot be opened or written, the lines go to stderr (which the service control manager discards) and the file is tried again at most once a minute. It holds the same lines as a console run and never the token or the credential.

**Moving from the scheduled task.** Earlier installs ran the agent from the scheduled task `Deceptionfield Agent`. The new install command and the RMM scripts treat a host that is enrolled, with no `DeceptionfieldAgent` service, as such a host:

1. Before trusting `agent.json`, they check that it and the state directory are owned by SYSTEM or Administrators; any local user can create folders under `%ProgramData%`, and a planted `agent.json` would otherwise skip enrolment.
2. They download and verify the new binary, but do not enrol: no token use, and the sensor stays the same.
3. They disable and stop the task (so its one-minute trigger cannot start the old agent again), replace the binary, run `service install`, which deletes the task once the service is registered, and `service start`. The output ends `already enrolled; moved to the DeceptionfieldAgent service`, exit 0.
4. If the replacement or `service install` fails and no `DeceptionfieldAgent` service exists, the task is enabled and started again and the error reported, so the host keeps its earlier agent. Once the service is registered the task is never restored, so the two never run side by side: if `service start` fails, or `service install` registered the service but could not delete the task, the host has a stopped, automatic service (it starts at the next reboot or with `Start-Service DeceptionfieldAgent`) and, in the second case, the task disabled.
5. A re-run on an enrolled host whose task file (`%windir%\System32\Tasks\Deceptionfield Agent`) still exists runs `service install` again, which updates the service in place and deletes the task, and then starts the service if it is stopped.

`service install` finds the task by its file in `%SystemRoot%\System32\Tasks`, which does not depend on the system language; only if that file cannot be checked does it list every task with `schtasks`. If the task cannot be removed, install says the service is registered but the task remains.

## What a manager can make it do

An agent does what its manager says, so it matters what the manager can say when somebody else runs it. These limits are in the agent; no manager can lift them, and the machine's owner can [add more](#what-this-machine-allows):

- **Updates**: only a later release, signed with a key kept offline ([Automatic updates](#automatic-updates)).
- **Decoy files**: only in the usual documents folder and in `shared_dir`, both set on the machine; never over a file it did not write; never a program, script, shortcut, installer, disk image, macro document or file of device settings (`.wsb`, `.mobileconfig`), nor a saved remote desktop connection that hands over this machine's drives. A decoy of that kind placed by an earlier version stays as it is. Status: *refused by this agent*.
- **Users' profiles**, where you allow them: only the lines that [breadcrumbs](breadcrumbs.md) consist of. In SSH settings a host's name, address, port, user and keep-alive, for a name that says where it leads and that the user does not have yet; in shell history the fixed sign-in lines; in PuTTY and WinSCP a session's address, port, user and password. Anything else refuses the whole edit. And only [inside that user's home folder](breadcrumbs.md#profile-edits), in files of their own.
- **Other machines**: only the [reach check](monitoring.md#check-reach), within its limits.

[If the manager is taken over](compromise.md) says what remains, and what to do.

## Files

The state directory is, by default:

| OS | Directory |
|---|---|
| Linux | `/etc/deceptionfield-agent` |
| macOS | `/Library/Application Support/Deceptionfield/agent` |
| Windows | `%ProgramData%\Deceptionfield\Agent` |

It holds `agent.json` (manager URL and bind address), `credential`, `agent.log` (Windows service only), `desired.json` (the cached plan, which tells anyone who reads it which ports and paths are decoys) and `spool/` (`events.jsonl`, `meta.json`). The agent never logs the token, the credential or request bytes.

On Linux and macOS the directory is created mode 0700 and the files are written 0600.

On Windows mode bits mean nothing, and `%ProgramData%` lets every local user read new folders and create their own, so `enroll` and `run` protect the directory by its ACL:

- It gets a protected DACL (nothing inherited from `%ProgramData%`) granting full control to `SYSTEM` and `BUILTIN\Administrators` only, inherited by every file and folder in it, including the spool. When the agent runs without elevation (a developer or test run), the account running it is granted full control as well, since it could not use the directory otherwise. An elevated agent also makes `BUILTIN\Administrators` the owner.
- A directory that does not exist yet is created with that DACL already in place, so no other user can slip a file into it first. A missing parent directory (for the default location, `%ProgramData%\Deceptionfield`) is created the same way.
- Nothing is followed. The directory, its immediate parent and everything below the directory are opened without following reparse points, and a reparse point (a junction, symbolic link or mount point) is refused. Otherwise another user could point `Agent`, or the folder above it, at a system tree and have an elevated `enroll` rewrite that tree's ACL. The owner is read and the DACL set through the same open handle, so the directory checked is the directory changed.
- The directory, its immediate parent, and every file and folder already in the directory (including `spool\` and leftover `*.tmp` files) must be owned by `SYSTEM`, `BUILTIN\Administrators` or the account running the agent; any other owner could have created them to read the credential or rewrite `agent.json`. The parent may also be owned by `NT SERVICE\TrustedInstaller`, which owns volume roots such as `C:\`. A file with more than one hard link is refused too, since the ACL change would reach its other names. The agent refuses with an error naming the offending path and, for an owner, the owner's SID: remove it and enrol again. The checks run on every `enroll` (before the token is spent), every `run`, and every time the agent saves its configuration, credential or cached plan.
- The agent never reuses a temp file. Before writing `agent.json`, `credential`, `desired.json` or the spool's files, it deletes any leftover `<name>.tmp` and creates it anew (`O_EXCL`), so a planted temp file cannot keep its own ACL or point elsewhere. This applies on every OS.

Run `enroll` and `run` as the same account, normally `SYSTEM` for a service or an elevated administrator. If an elevated agent cannot make Administrators the owner, the owner stays the enrolling account, and a later `run` as `SYSTEM` refuses the directory.

## Behaviour

- Every 5 seconds the agent syncs with the manager (reporting its listeners, what was reached, spool statistics and an `agent` block), reconciles its listeners to the plan, caches the plan and ships up to 100 events. An acknowledgement is accepted only when the receipt equals the submitted ids, in order.
- The cached plan is served at start, before the first sync, and keeps serving through manager outages. Transient errors back off from 5 s, doubling to 60 s with jitter.
- If the manager answers 403 to a sync (the credential was revoked), the agent stops all listeners, cutting in-flight connections, deletes `desired.json` and retries every 60 s. Retiring a sensor makes the manager send a null manifest, which also stops serving.
- A 422 on events means the manager refuses an event for its content. The agent then sends the first event alone; after 3 consecutive rejections it drops that event and reports it as loss in the next sync, logging only the event id. Before 0.2.5 a full site answered 422 too, and events were lost; now it [makes room](architecture.md#how-much-is-kept).
- The spool holds 20000 events. Beyond that, new events are dropped and reported as loss and gaps. Shipping sends batches of 100: after a full batch is acknowledged the next follows at once, up to 5 batches (500 events) per 5 second cycle, about 100 events per second, the same as the Python sensor's 100 per 1 second loop. An error, a receipt mismatch, a short batch or poison isolation ends the cycle.

## Capabilities

`http`, `https`, `tcp-banner` and `file-decoy` (plus `file-read-linux`, `file-read-windows` or `file-read-macos` when open detection works; see [Capabilities per OS](#capabilities-per-os)), the protocol decoys, `profile-edit` (and `profile-registry` on Windows) for the [breadcrumbs](breadcrumbs.md#profile-edits) made in users' profiles, and `decoy-host` and `decoy-host-v6` when the agent can hold [decoy hosts](decoy-hosts.md). HTTP answers GET and HEAD only, reads a request head of at most 8192 bytes within 3 seconds, and covers the outcomes served, headers sent, 410 expired, inactive and missing. Every other method gets a 405; `POST`, `PUT`, `PATCH` and `DELETE` are recorded with the outcome `refused` when the manager takes detail (see [What a decoy keeps](#what-a-decoy-keeps)), and no other method is. TCP banner sends the banner, reads what the client sends first (at most 1024 bytes, for at most 3 seconds, then closes) and records the connect and the banner. Each listener allows at most 256 concurrent connections and uses a 10 second write timeout. Both match the Python sensor's HTTP and TCP handling byte for byte. `https` is the same web decoy behind a certificate: see [A web decoy over HTTPS](protocol-decoys.md#a-web-decoy-over-https). `reach-check` tries the client's other decoys when an admin asks: see [Check reach](monitoring.md#check-reach); `"reach": false` in `agent.json` turns it off.

## What a decoy keeps

Each network event carries a `detail`: what the client sent, bounded, so an analyst can see what the source did. The Python sensor keeps the same; the limits and the redaction are the same code in both and the manager checks them again.

| Decoy | Kept |
| --- | --- |
| HTTP | The path (only of a request that matched no placement), query parameter names (16 of 64 characters; never values), the headers `User-Agent`, `Referer` (without query or user:password), `Accept-Language`, `X-Forwarded-For`, `Via`, `Content-Type` and `Host` (256 characters each), the scheme of an `Authorization` header, the stated `Content-Length`, and of the body: bytes read (at most 4096), its SHA-256 and an excerpt of 256 characters |
| HTTP sign-in | The user name from HTTP Basic authentication, or from the `username`, `user`, `email` or `login` field of a posted form or JSON object (120 characters), and of the password its length, the first 8 hex digits of its SHA-256 (which the manager stores under a key of its own) and its shape; its cleartext only with research capture |
| Protocol decoys | See [Protocol decoys](protocol-decoys.md): the user, domain and workstation of a sign-in, what the protocol says of the client, a client fingerprint; a challenge-response for the manager to test and fingerprint; with research capture, a cleartext password the protocol carries in clear and the session |
| Decoy hosts and the poison watch | See [Decoy hosts](decoy-hosts.md) and [Name poisoning detection](name-poisoning.md): of an ARP request or IPv6 neighbour solicitation for a decoy address, the device that asked, its hardware address and `via` (`arp` or `ndp`); of an answer to a bait name, the protocol, the name and the address the answer gave. A connection to a decoy on a decoy host address names that address (`local`) |
| TCP banner | Bytes received (at most 1024 are read) and sent, how long the connection lasted, an excerpt of 256 characters, the first 64 bytes as hex and the SHA-256 of what was read |

- **A password leaves the host only for research.** The agent computes the length, the short digest and the shape; it sends the cleartext only when the manager says its capture level is `research` and the protocol carried the password in clear, and the manager encrypts it at once (see [Research capture](research.md)). Excerpts are redacted before they are cut: values of fields named like a password, passcode, PIN, secret, token, credential or API key (in a form, a JSON object or a multipart form), `PASS`, `AUTH` and `LOGIN` lines, and `Authorization` and `Cookie` headers become `[redacted]`, and the digest and hex of those bytes are then left out. The redaction goes by names and line shapes; bytes sent to a TCP decoy that nothing marks as a secret are kept like any others.
- **Text is made harmless on the host.** Every byte that is not printable ASCII becomes a dot, so no control character or NUL is sent, and each field is cut to its limit. The agent never logs what a client sent.
- **Rules.** A request that carries a sign-in raises `decoy-credential-tried` (high). Data sent to a TCP decoy raises `decoy-service-data` (low); a connection that sends nothing, such as a port scan, raises nothing, as before. Findings from one source join one incident, so a scan opens one incident and sends one `opened` notice, however many requests it makes. An automation exception with the reason `scheduled scanner` covers both rules for its address and time on every listener of the sensor, including requests and connections that reach no placement.
- **Older managers.** The manager's sync answer says `"detail": 1` when it takes detail. Until it does, the agent sends events without it and does not record refused methods, so an agent newer than its manager loses no event. A manager newer than its agent stores events without detail as before.

## Wire additions

- `POST /wire/enroll/`, unauthenticated. Body `{token, hostname, agent}`; response 201 `{credential, sensor, site}`. An unknown, used, exhausted, revoked, expired or archived-client token gets a uniform 403 `{"error": "Enrolment token rejected"}`; a malformed body, or a plan the manager cannot build within the contract, gets 422 `{"error": "Enrolment outside contract"}` and leaves the token unused. Issue and redemption are audited as `enrollment.issue` and `enrollment.redeem`.
- The sync report gains an optional `agent` block: `{version, os, arch, mode, capabilities}` (at most 48 capabilities). Sensors that omit it are unaffected.
- An event gains an optional `detail` (see [What a decoy keeps](#what-a-decoy-keeps)) and the actions `POST`, `PUT`, `PATCH` and `DELETE` with the outcome `refused`; the sync answer gains `detail`, the newest detail version the manager takes. The manager refuses (422) an event whose detail has an unknown key or a value over its limit.
- The agent declares `contract: 1`, so the manager never sends it `repeat_asset` or `render`, nor an SSH listener unless it says it serves one (capability `ssh`, from 0.2.4).

## Health and status

Once the manager says it takes them (its sync answer carries `health: true`), the agent adds a `health` block to
every sync report: its uptime, memory, goroutines, the free space where it keeps its state, its clock, its own
unicast addresses (at most 16) and, when packet capture is built in, the packet capture backend and
its counters. An older manager is never sent the block.

The console opens each agent at **Clients → client → Agents → the agent's name** (`/app/clients/SLUG/agents/NAME`)
on its **Status** tab, the default: whether it reports, its problems, its listeners and decoy files, its queue,
and the health figures. **Settings** holds its research capture level and packet capture; **Setup** has the
packet capture setup script for its OS (see [Packet capture](packet-capture.md)). The agents list shows each
agent's problems as a badge.

The manager finds these problems in a report (`health.agent_problems`):

| Problem | Level |
|---|---|
| No report for 90 seconds / 15 minutes | Warning / failure |
| A decoy listener is not serving (with the OS's reason, such as a port in use) | Failure |
| A decoy file could not be placed, or was changed and is being restored | Failure / warning |
| File access watching is unavailable | Warning |
| 1,000 events waiting to be sent, or one waiting over an hour | Warning / failure |
| Events lost because the queue was full | Warning |
| Under 1 GB free for its state (under 100 MB: failure) | Warning / failure |
| Its clock more than 2 minutes from the manager's | Warning |
| Packet capture on but not capturing, or dropping over 5% of packets | Failure / warning |

Problems are shown on the agent's page and the agents list. They do not change the client ranking on the
dashboard, which is still decided by sensor, decoy and delivery states (see [Monitoring](monitoring.md)).

The addresses let the manager say which of your agents' hosts an internal source address is: the source page
of such an address names the agent's host.

## Endpoint mode (decoy files)

Besides the network listeners, the agent places decoy files on the host and reports when one is opened, changed, renamed or deleted. It runs in the same process and uses the same sync; the sensor appears in the console as before.

**Plan items.** A plan item has a `surface`: `network` (a path served over HTTP, as before) or `endpoint` (a file). An endpoint item is `{id, title, surface: "endpoint", filename, location, text, audience}` and has no `path`; a network item has no `filename` or `location`. A saved plan from before surfaces existed reads as network items. `filename` is 1 to 80 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit, with no `..`, no trailing dot or space and no Windows reserved name (`CON`, `NUL`, `COM1` and so on). Names are unique within a location, ignoring case. A plan holds at most 20 items.

**Location mapping.** `location` is `documents` or `shared`.

| Location | Linux | macOS | Windows |
|---|---|---|---|
| `documents` | `/srv/share` | `/Users/Shared` | `C:\Users\Public\Documents` |
| `shared` | `shared_dir` from `agent.json` | `shared_dir` | `shared_dir` |

`shared_dir` is a key in `agent.json`; there is no enrolment flag for it. While it is unset, `shared` files go to the `documents` folder (its default would otherwise be the protected state directory, where the decoys would be unreadable by anyone else). A configured `shared_dir` is created if missing; the `documents` folder is created only on Linux, and only its last level: the agent makes `/srv/share` (mode 755) when `/srv` exists, so the default plan's files land on a fresh server. On a host without `/srv`, and on any OS whose documents folder is missing, its items fail with the reason `location folder missing` and are placed once the folder exists. An unsupported OS fails the item with a reason.

**Placement.** The manager gives file placements to an agent once it advertises `file-decoy`, on its next sync after enrolment (once per sensor, recorded on the sensor as `endpoint_placement`, `none` then `placed`; a plan edited afterwards reaches agents that already have placements only when an admin applies it to them, with **Apply to agents** on the client's [Decoys tab](console.md#onboarding-wizard), and an operator's rollback to a revision without files stands). The agent never overwrites a file it did not place. It records the identity of every file it places in a ledger in its state directory; a file that already has the name but is not in the ledger makes the item fail with the reason `name in use`, and nothing is written. Rename or remove that file. Files are written through a no-follow handle, never through a link, and a reparse point or symbolic link in the path is refused (cloud placeholders such as OneDrive files are not refused).

**Drift.** Every 30 seconds the agent compares each decoy with what it placed. A decoy that was deleted, renamed or rewritten raises a `decoy-drift` event and the agent restores it. A file that cannot be read (locked by another program) is retried on the next pass and counts as modified only after repeated failures, so a locked decoy cannot hide tampering. A decoy that could not be restored is retried as a restore and reported as failed, with a reason, until it is.

**Opens.** A watcher reports an open of a decoy as an event carrying the actor (below). Opens by the agent itself are ignored. The first open of a file by each user is reported; their further opens within a minute are summarised in one event under the same name (`+2 more`), which joins the first one's incident. A second user within that minute is reported at once. On Linux the kernel asks the agent before a bait file is opened, so whoever opens it is named however soon their program ends. The program waits for the moment it takes to read who it is, and is always let through. Only the bait files are held this way, never anything else in their folder, and if the agent stops, nobody waits. Where a kernel or a file system cannot do that, the agent looks after the opening, as before 0.2.6-hf; a program that has ended by then leaves its number only. Such an open joins the incident of the file's last reader and names nobody. A file opened over 500 times a minute is only counted from there on.

**Findings.** Two rules apply to file events:

- `restricted-file-opened` ("Restricted decoy file opened"): a decoy placed with audience `restricted` was opened, and no automation exception matched.
- `decoy-drift` ("Decoy file changed"): a decoy was modified, renamed or deleted. The agent restores it. It sees the change, not who made it: within five minutes of an opening it joins the incident of whoever opened that file, so a program that opens and encrypts is one incident with a name.

**Actor.** A file event carries `actor`: `{user, process, pid}`, each as far as the OS reports it. It is stored on the observation and shown with the finding's evidence ("Host actor") and in the API's observation. It never contains file contents. A short-lived opener may be known by its pid only.

### Capabilities per OS

| Capability | Linux | Windows | macOS |
|---|---|---|---|
| `file-decoy` (place, drift check, restore) | yes | yes | yes |
| `file-read-linux` (open detection with fanotify) | needs root | n/a | n/a |
| `file-read-windows` (open detection from the Security log) | n/a | needs SYSTEM or Administrator | n/a |
| `file-read-macos` (open detection with eslogger) | n/a | n/a | macOS 13 or later, root and Full Disk Access |
| `profile-edit` (breadcrumbs in users' profiles) | yes | yes | yes |
| `profile-registry` (PuTTY and WinSCP saved sessions) | n/a | yes | n/a |
| `decoy-host` (decoy host addresses) | needs root | needs SYSTEM or Administrator; Npcap to see who asks | needs root |
| `decoy-host-v6` (IPv6 decoy host addresses) | needs root and an IPv6 kernel | as `decoy-host` | needs root |

On macOS the agent runs Apple's `eslogger open` (an Endpoint Security client, macOS 13 and later) and reads its JSON lines for the decoys' paths. macOS lets it run only for a process with Full Disk Access: grant it to `/usr/local/bin/deceptionfield-agent` in System Settings, Privacy & Security, or push a PPPC profile from your MDM. The install command reminds you. Without it the watcher reports `needs Full Disk Access for the agent`, and on an older macOS `needs macOS 13 or later (eslogger)`. eslogger reports every open on the Mac and the agent looks only for the decoys' paths in each line, so a decoy reached through another path (a symlink, a hard link) is not matched there. Without the privilege, or if the kernel or file system cannot be watched, the agent still places decoys and detects drift, and reports the open watcher as unavailable with a reason (for example `fanotify not permitted (needs root)`, `audit policy disabled`); the capability is advertised only when open detection works. Linux opens are matched by file identity on the decoy folders, with the agent never blocking the opener (notification class only).

### What the agent changes on Windows

Open detection on Windows reads event 4663 from the Security log, so the agent changes the host's audit setup. Exactly:

- It adds an audit entry (a SACL ACE) to each decoy file for successful reads, set when the file is placed. It does not set an inheritable entry on the folder, which would audit every file in Public Documents.
- It enables the File System audit subcategory (success) if it is off, and keeps it on: it re-checks on every sync and re-enables it if Group Policy turns it off. While the policy is off and cannot be re-enabled, the watcher reports `audit policy disabled` and the agent does not claim to be watching.
- It leaves the subcategory enabled when the agent is uninstalled. Turn it off yourself (`auditpol /set /subcategory:"File System" /success:disable`) if you do not want it.
- It needs `SeSecurityPrivilege` (SYSTEM or an elevated administrator) and uses it only for these calls.

**Security-log volume.** The agent's own drift check opens every decoy every 30 seconds, and each open is a 4663 event: about 2,880 events per decoy per day, in addition to real opens. Size the Security log accordingly. The agent ignores its own pid and does not report these.

**Scanner allowlist.** Defender and the search indexer read new files in shared folders. 4663 reads are dropped only when the image is one of these exact paths (case-insensitive): `%SystemRoot%\System32\SearchIndexer.exe`, `SearchProtocolHost.exe` and `SearchFilterHost.exe` (the last two also under `%SystemRoot%\SysWOW64`); `MsMpEng.exe`, `NisSrv.exe` and `MpDefenderCoreService.exe` in `%ProgramFiles%\Windows Defender` (and `%ProgramW6432%`), or in exactly one version folder under `%ProgramData%\Microsoft\Windows Defender\Platform`. The same names anywhere else (for example `Windows\Temp`, `System32\spool\drivers\color`, or `C:\Program Files Evil\`) are reported. The count of dropped reads is logged at most once a minute. A process injected into a real scanner is missed; that needs administrator rights already.

## Upgrade

Agents of this release update themselves (below). A rebuilt release of the same version is not offered to them, so replace those by hand. To upgrade one by hand, or an agent older than 0.2.4: stop the agent, replace the binary, start it. State in the directory is kept. On Windows, running the current install command or RMM script on an enrolled host does not replace the binary: it says `already enrolled` (and moves a host still on the scheduled task to the service, replacing the binary then).

### Automatic updates

The manager bundles an agent for each OS and architecture, built with it. When an agent reports an older version than the bundled one, the sync answer offers it `agent_update`: `{version, name, url, sha256}`, the SHA-256 taken from the manager's own `SHA256SUMS`. The agent then:

1. downloads the binary from `url` (the manager's `/agent/download/`, or the download mirror in **Settings, Agents**), at most 64 MB, and checks its SHA-256. It then fetches the manager's `SHA256SUMS` and `SHA256SUMS.sig` and refuses the binary unless the list names it and is **signed with a release key built into the agent**. The private half of that key is kept offline ([keys/README.md](../keys/README.md)), so a manager in the wrong hands cannot sign anything. It refuses any version that is not later than its own, signed or not: an old release has holes that are known by now;
2. runs the downloaded binary with `version` and refuses it unless it prints the offered version: a binary that cannot run here (the wrong architecture, a corrupt file, a crash at start) would never reach the code that rolls back;
3. keeps its running binary as `<binary>.previous`, moves the new one into its place and writes `update.json` in its state directory;
4. restarts into the new binary: on Linux and macOS it re-executes itself in place (same PID, so systemd and launchd see one service); on Windows the service exits with an error and the service manager starts it again after a minute (its failure actions).

On Linux the service has the *previous* binary look at a pending update before each start, so a new one that dies before it can count its own starts is put back as well (after 4 starts, about half a minute).

The new binary must sync within 5 minutes of its first start, and in at most 3 starts. The time the service manager takes to start it does not count: Windows waits 5 minutes after several failures in a day. Otherwise it puts `<binary>.previous` back (keeping the bad one as `<binary>.failed`), restarts into it and reports `rolled-back`, and its Status tab shows the problem `update-rolled-back`. The manager may only have been out of reach, so the agent tries that version again a day later, or at once when an admin presses **Update everyone now**. (An agent up to 0.2.5-hotfix refuses that version for good and takes the next one.) A failed download or hash is retried after an hour. Each report after the update carries `update: {state, from_version, to_version, reason, at}` (`updated`, `rolled-back` or `failed`), shown on the Status tab as **Last update**.

**A few machines first.** A new version goes to a few agents first: one of each system, and one in twenty of all, at most ten, of as many clients as there is room for. The others follow after **Hours between the first agents and the rest** (24; `agents.update_wait_hours`), if at least one of the first runs it. A client's agents wait when one of the first there put it back, or any three of that client did; the other clients go on, so nobody at one client can hold an update for all. When none of the first runs it, some agents of other clients get it and the wait begins again; with no other client it is held. **Settings, Agents** says who waits and why, install health warns, and **Update everyone now** goes on regardless. 0 hours updates everyone at once.

Updates are on by default. **Settings, Agents, Update agents automatically** turns them off for every client (`[agents] auto_update = false` pins it), and the switch in a client's **Agents** section pauses them for that client (`PUT /api/v1/clients/{slug}/agent-updates`, audited). A development build (`version dev`) neither offers nor takes an update. The Docker sensor is updated with its image, not this way.

The binaries a manager hands out are the ones in its image. The release's Windows and macOS assets may be signed and notarized after the image is built ([Code signing](#code-signing-disabled)); an agent updated by its manager runs the image's build of the same version.

## Code signing (disabled)

Unsigned binaries trigger SmartScreen on Windows and Gatekeeper on macOS. The release workflow carries both signing jobs but they do nothing until the owner turns them on.

- Windows Authenticode: set the repository variable `AGENT_AUTHENTICODE` to `true` and add the secrets `AGENT_AUTHENTICODE_PFX_BASE64` (the code-signing certificate as a base64 PFX) and `AGENT_AUTHENTICODE_PASSWORD`.
- macOS signing and notarization: set the repository variable `AGENT_NOTARIZE` to `true` and add `AGENT_APPLE_CERT_P12_BASE64` and `AGENT_APPLE_CERT_PASSWORD` (a Developer ID Application certificate), `AGENT_APPLE_ID`, `AGENT_APPLE_TEAM_ID` and `AGENT_APPLE_APP_PASSWORD` (an app-specific password).

When a job runs, its signed binaries replace the unsigned ones before `agent-SHA256SUMS` is computed and signed.
