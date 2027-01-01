# If the manager is taken over

Read this before you need it, and keep a copy that is not on the manager. It assumes that somebody else controls the manager's host, or holds an MSSP admin account.

## What they can and cannot do to your machines

An agent of 0.2.5-hotfix or later limits its manager, whoever runs it:

- **It installs no program of theirs.** An update must be a later release, signed with a key that is not on any manager or on GitHub.
- **It writes no file that runs.** Decoy files go to the two folders set on the machine, never over somebody's file, and never as a program, script, shortcut or macro document. In users' SSH settings, shell histories and saved sessions it writes only the few lines breadcrumbs consist of.
- **It scans nothing** but the limited [reach check](monitoring.md#check-reach).
- **It gets no further than the machine's owner allows**, where they set [limits](agent.md#what-this-machine-allows) (0.2.7).

What remains, where nobody set limits: they can take your decoys down or change them, open further ports for decoys, show a web page of their own to your staff, switch packet capture on around decoy hits, and read what your decoys caught. Treat every planted password as known to them, and to whoever had a backup that was not encrypted. **Agents older than 0.2.5-hotfix do not have these limits**: treat their machines as reachable by whoever has the manager.

## Stop it

1. **Cut the manager off** at the network, and leave it running if you want to investigate it. If you cannot, stop it: `docker compose stop`. Agents go on serving their last plan and keep what they catch.
2. **If you must stop the agents too**, through your RMM: `systemctl stop deceptionfield-agent` on Linux, `sc.exe stop DeceptionfieldAgent` on Windows, `launchctl bootout system/com.deceptionfield.agent` on macOS (your own name, if you gave the agent one).
3. **Keep the evidence**: the audit log in your SIEM (a manager can change its own copy), and a copy of the host's disk.
4. **Withdraw what the manager could use elsewhere**, at the other end: cloud connector and single sign-on credentials, destination and chat tokens, AI and PSA keys, the tunnel token. Assume all of them were read, and every captured password too.

## Start again

1. Install on a **new host**. Restore the last backup from before the break-in, or start empty. A restored `manager.key` is one they may have: start empty if you do not know when they got in.
2. Give every person a new password and a new second factor (`deceptionfield mfa-reset`), and make every API and feed token again.
3. **Enrol every agent again**, with new tokens: `deceptionfield-agent enroll --force --manager https://NEW --token TOKEN`, then restart the service. Its old credential is worthless to the new manager.
4. Plant new bait: the old passwords and tokens are known to them. A use of an old one after this day is them.
5. Tell the clients concerned what was held about them. Your contracts and the law may set a time for that.

## Before it happens

- Give the manager **its own host** and as few admins as you can, each with a hardware key. Switch on [a second admin](approvals.md).
- Send its records and [its audit log](notifications.md#the-audit-log-in-your-siem) to a **SIEM it cannot change**.
- [Encrypt backups](backups.md#encrypt-them) to a key that is not on it.
- Have each machine [write its hits itself](agent.md#the-machines-own-log-of-hits) as well, and set [what it allows](agent.md#what-this-machine-allows). Then an alert reaches you that the manager cannot hold back.
- Put an **internet decoy on a machine of its own** that can reach only the manager, in a site of its own, and rebuild it every month.
- Try this page once a year, with one client's agents.

## If the release key is lost or taken

This is for whoever publishes releases. The key that signs them protects every install. An agent trusts the keys that are built into it (`agent/internal/update/release.keys`), and **any one of them is enough**. So a second key helps when the first is lost, and is a second thing that can be stolen.

**Have two, before you need them.** `bash scripts/release-key.sh new PATH` makes another one and adds its public half to that file. It counts for agents that run a release with it, and not for older ones. Keep each in a place of its own, offline, with a passphrase of its own, and its passphrase elsewhere again. Sign with the first; try the second once a year: `release-key.sh prove` says whether a signature holds.

- **One is lost:** sign with the other, and make a new second one.
- **One is stolen:** take its line out of `release.keys`, and publish a release signed with the other. Say so at once: an agent trusts the stolen key until it runs that release.
- **Both are lost:** make new ones. Agents have to be updated by hand once.
