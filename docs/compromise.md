# If the manager is taken over

Read this before you need it, and keep a copy that is not on the manager. It assumes that somebody else controls the manager's host, or holds an MSSP admin account.

## What they can and cannot do to your machines

An agent of 0.2.5-hotfix or later limits its manager, whoever runs it:

- **It installs no program of theirs.** An update must be a later release, signed with a key that is not on any manager or on GitHub.
- **It writes no file that runs.** Decoy files go to the two folders set on the machine, never over somebody's file, and never as a program, script, shortcut or macro document. In users' SSH settings, shell histories and saved sessions it writes only the few lines breadcrumbs consist of.
- **It scans nothing** but the limited [reach check](monitoring.md#check-reach).

What remains: they can take your decoys down or change them, open further ports for decoys, switch packet capture on around decoy hits, and read what your decoys caught. **Agents older than 0.2.5-hotfix do not have these limits**: treat their machines as reachable by whoever has the manager.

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
- Put an **internet decoy on a machine of its own** that can reach only the manager, in a site of its own, and rebuild it every month.
- Try this page once a year, with one client's agents.

## If the release key is lost or taken

The key that signs agent releases protects every install. If it is lost, make a new one and publish a release that lists both public halves, signed with the old one if you still have it; otherwise agents have to be updated by hand once. If somebody else has it, publish a release that no longer lists it, and say so: agents trust the old key until they run that release.
