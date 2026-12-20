# Name poisoning detection

When DNS cannot resolve a name, Windows asks the LAN instead, over LLMNR and the NetBIOS name service, and macOS and Linux ask over mDNS. Any host may answer. A poisoner (Responder, Inveigh, the modules of most attack frameworks) answers for every name it hears, so a mistyped share name or a stale drive mapping hands it a connection, and Windows then sends it the user's NTLM sign-in to crack or relay. It is one of the first things an intruder runs on a LAN, and it is quiet: nothing goes to a server you log.

The poison watch turns this around. The agent asks the LAN, now and then, for names that do not exist. Nothing legitimate answers for a name that is not its own, so any answer is a poisoner, and the answer names its address.

## Turning it on

Add a `poison-watch` listener with the bait names to ask for:

```yaml
listeners:
  - {id: watch, protocol: poison-watch, names: [FS-BACKUP02, PRINTSRV-OLD, wpad-legacy]}
```

The rules for a bait name:

- It is a valid NetBIOS name: a letter, then up to 14 letters, digits or hyphens.
- A plan has 1 to 8 names, and at most one `poison-watch` listener.
- Choose names an intruder would expect to exist and would not doubt: an old file server, a backup host, a print server.
- **Never use the name of a real device.** A Windows host answers LLMNR for its own name. Before every round the agent looks each name up in DNS (and the hosts file) itself, without the fallback, and skips any name that resolves. It also skips its own host name. Skipped names are listed on the listener's health line as `Not asked: …`.

Every agent advertises `poison-watch`: Windows, Linux and macOS. On Windows, run it on an agent whose host is on the user LAN, where a poisoner would sit.

## What the agent sends

Every 10 to 20 minutes (a random interval, so a poisoner cannot learn a beat and go quiet for it), and about half a minute after it starts, the agent sends one question per bait name over each protocol:

| Protocol | Sent to | Asked as |
|---|---|---|
| LLMNR | 224.0.0.252 port 5355 | `FS-BACKUP02`, type A |
| NetBIOS name service | each interface's broadcast address, port 137 | `FS-BACKUP02<20>` (a file server, which Responder answers by default) |
| mDNS | 224.0.0.251 port 5353, asking for a direct answer | `FS-BACKUP02.local`, type A |

It then listens for three seconds. It never connects to whoever answers, and never sends a credential: the answer alone is the evidence.

## What it raises

An answer is a `query` / `answered` event on the `poison-watch` listener, from the address that answered. Its evidence holds the protocol, the bait name and the address the poisoner gave, which is usually its own. It raises `name-poisoning-detected` (high, T1557.001). Each round reports each answer once per protocol, name and answering address.

The playbook says what to do:
1. Find and isolate the answering host.
2. Treat as captured the NTLM credentials of accounts that signed in on that LAN since the poisoner appeared.
3. Turn off LLMNR and NetBIOS over TCP/IP by Group Policy wherever nothing needs them. This is the fix, and the watch keeps working after it: the agent asks even where Windows no longer does.

## Limits

- The agent asks on the LAN its default route leaves by, and broadcasts NetBIOS on every interface. A poisoner on a LAN no agent is on is not seen.
- Responder's analyze mode (`-A`) listens without answering, and some poisoners answer only chosen names. Neither is seen until it answers.
- Some poisoners send their mDNS answer to the multicast group rather than to the asker. The agent also listens there, but on a host where another program holds port 5353 exclusively it may miss those. LLMNR and NetBIOS answers always come straight back.
