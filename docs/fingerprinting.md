# Fingerprint resistance

A decoy that answers the way every other copy of it answers is found once and then everywhere: a scanner that has seen one Deceptionfield deployment should not be able to pick out the next by a version string, a host name or a fixed date. Deceptionfield gives each sensor its own identity, checks every decoy against known honeypot tells in its test suite, and can hold a scanner in a tarpit.

## Personas

Each sensor's decoys claim one consistent host, its **persona**, drawn from a seed:

| What | Drawn from |
|---|---|
| OS | Ubuntu 22.04, Ubuntu 24.04, Debian 12 or Rocky Linux 9, with a kernel, `uname -v`, `/etc/issue` and message of the day of that release |
| Service versions | OpenSSH, nginx or Apache, MySQL (MariaDB on Debian), PostgreSQL, Redis, memcached, vsftpd, Postfix and Dovecot greetings, all of that release's own packages |
| Other products | MongoDB, Elasticsearch, Docker, Kubernetes, Asterisk, ComfyUI and the GPU it reports, the model the OpenAI-compatible decoy serves, a printer model and its location, an Android device |
| Windows | The build the NTLM decoys (SMB, RDP, LDAP, SQL Server) claim (Server 2016, 2019 or 2022) and the SQL Server version |
| Names | A NetBIOS domain and host name for the Windows decoys, a Linux host name, an Elasticsearch node and cluster, a Docker daemon id, the shell's admin account |
| State | An uptime, the last sign-in and the private address it came from, process ids, counters, the date models were pulled |

The versions are real releases, chosen to agree with one another: an Ubuntu 22.04 persona never claims PostgreSQL 16. They are plausible, not necessarily the latest patch level. A release's commit and build date are the maker's own, taken from the released programs, so they are the same for every persona that claims it, as they are for real installs.

**Seeds.** The manager sends each sensor a seed in every sync answer. It is keyed with the manager's secret, the client's persona seed and the sensor, so it differs per sensor and cannot be worked out from outside. An agent whose manager sends none (an older manager) seeds one from its own credential, and an agent that has not synced yet uses a random one: no two agents answer alike in any case.

**Domain.** The NetBIOS domain is the client's own, made from the first word of its name (`Acme Hospital` gives `ACME`), unless an admin sets one. A placeholder (`Default client`, `Client`) makes none, because no real network is called `DEFAULT`: such a client gets a common one (`CORP`, `HQ`), the same for all its sensors. A client that claimed `DEFAULT` before keeps it over an upgrade, so that no server changes its name under someone who has seen it, and **Decoy identity** says that it should be changed. A listener's `banner` (`DOMAIN\HOST` or `HOST`) still names the host of that one decoy.

**In the console.** The client page's **Decoy identity** shows the domain, and for each sensor what its decoys drew (as the sensor reported it). The MSSP admin and the client's admins can set the domain, go back to the one made from the name, or **Draw new identities** for every sensor; each change is in the audit log as `client.persona`. Sensors take the change at their next sync. API: `GET` and `PUT /api/v1/clients/{slug}/persona` with `{"domain": "CORP"}` or `{"reroll": true}`.

**Connections already open keep the persona they started with.** A persona changes only when its seed or domain does, so the last sign-in it claims stays put between syncs.

## Several servers on one agent

By default every decoy of an agent says it is the same host. Give the host twenty addresses and a scan sees twenty times the same server: the same names, the same versions, the same certificates and the same open ports. From 0.2.4 an agent can be several servers. On the agent's page, **Settings, Servers it pretends to be**:

- **Every address is a server of its own** gives each address a persona: its own system, versions, names, uptime, keys and certificates. Its host names carry the address's last number (`web17`, `FS17` at `10.0.0.17`), so no two of a subnet are alike. They share the client's domain, as servers of one network do.
- **Add a server** names one: a label, its addresses, and, if you like, its system, Windows name, Linux name and domain. What you leave empty is drawn. It can be for some decoys only, which is how one address can hold a mail server and a printer behind it. The most precise choice wins: address and decoy, then address, then decoy.

The same open ports everywhere still give it away. In the manifest, `listen_on` serves a listener on some addresses only, and a port can then be one service here and another there:

```yaml
per_address: true
identities:
  - {id: files, addresses: [10.0.0.5], windows_name: FILES01, os: windows-2022}
listeners:
  - {id: smb, protocol: smb, port: 445, listen_on: [10.0.0.5]}
  - {id: db, protocol: mysql, port: 3306, listen_on: [10.0.0.6, 10.0.0.7]}
  - {id: web, protocol: http, port: 443, listen_on: [10.0.0.8]}
```

- The addresses must be the host's own (or a [decoy host's](decoy-hosts.md)); one that is not is reported as that listener's problem, and its other addresses keep serving.
- **`os`** is `windows-2016`, `windows-2019`, `windows-2022`, `ubuntu-22.04`, `ubuntu-24.04`, `debian-12` or `rocky-9`. A Windows server answers as one: the build in SMB, RDP, LDAP and SQL Server, TTL 128, and one name for all of it. Decoys that would show Linux there (SSH, FTP, SMTP, Telnet, Redis, Memcached, Docker, Kubernetes, Elasticsearch, POP3, SIP, printers, ADB, TR-069, ComfyUI, Git) are refused on its addresses: give them other ones with `listen_on`. An agent from before this field draws the system as it did.
- One agent serves at most 128 listeners and 64 identities.
- An agent enrolled with `--bind ADDRESS` listens there only; a plan never widens that.
- Off until you set it: an agent that had one identity keeps it. An agent older than 0.2.4 and the Docker sensor stay one server, and are not sent a listener that has `listen_on`, which they would open on every address.
- **What still ties them together:** one network card (the same MAC address, seen from the same network segment), one kernel (TCP options, ICMP answers), and the ports of the host's own services, such as its real SSH. Put a decoy agent on a host of its own where that matters.

## Network behaviour

- **TTL.** The SMB, RDP, LDAP and SQL Server decoys, and every decoy of a server that is given a Windows system, answer with TTL 128, as Windows does; every other decoy with 64. It is set on the listening socket, so the SYN-ACK carries it. A host that serves both families shows both; the TCP stack's other traits are still the agent's OS's.
- **No Multipath TCP.** Decoy listeners are plain TCP. Go's default would offer Multipath TCP, which no Windows server and few Linux services do, and the kernel then refuses the TTL.
- **Timing.** A connection's first answer waits 3 to 28 ms at random, so a decoy does not answer every handshake in the same few microseconds.
- **TLS.** The RDP decoy's self-signed certificate names the persona's host and domain, as a Windows host's does; the Kubernetes decoy's names `kube-apiserver`. Each is made once per persona, kept in the agent's state folder (`tls/`, readable by root only) so that a restart does not change it, replaced when it ends, and back-dated by 1 to 150 days, valid for 180 days as Windows makes an RDP certificate.

- **A server that is given a Windows system** answers with TTL 128 on every port that is its own (`listen_on`, or an identity for that decoy). A port that several servers of different systems share on every address has one TTL: give such a decoy `listen_on`.

## What was done stays done

A tool that attacks by itself checks whether a server is real: it asks the same thing twice, and it comes back to see whether what it did is still there. The agent's decoys hold up to both.

- **What moves on a real host moves.** Free memory, the load, the uptime and the newest process number in the fake shell change from one second to the next and agree with each other. Its logs were written to within the last hours.
- **What a visitor changed is there when they come back**, for six hours: a file in the shell, a key in Redis or memcached, a container, a copied model, a wiped index or database, a table, a deleted mail. Nobody else sees it, so nothing one intruder leaves is ever served to another. It is in the memory of the decoys' process only: at most 256 visitors, each part with a bound of its own.
- **A decoy does not say it reached a place it cannot.** It has no way out. A model or an image from the visitor's own server fails as on a host without internet, and the address is on record. Ollama's library and Docker Hub are taken to be reached through a company's mirror.
- **Nonsense gets the answer of the original.** What is no request, plain HTTP on a TLS port, an old protocol version: nginx, Apache, IIS, Ollama, Docker, Kubernetes, PostgreSQL and MongoDB each have their own words for it, and the decoys use them. A server that stays silent keeps a scanner waiting, and tells it something.
- **Work takes time.** A model answers word by word, in the time it says it took; a download of gigabytes takes some seconds.
- `find` searches, `SELECT` selects: the shell's `find` knows age, size, rights and owner, and the MySQL and PostgreSQL decoys hold a few tables of an application, with people who do not exist.

`agent/internal/listener/honest_test.go` asks every protocol decoy twice, and again in a new connection; a new protocol fails the test until it says whether it keeps what a visitor changes. The Docker sensor stands behind a proxy, from which every visitor has the same address: its decoys keep nothing between connections, so that nobody finds what somebody else left.

## Decoy files

A decoy file is dated 20 to 400 days back, fixed per path and content so a restored copy keeps its date. On Linux and macOS, when the agent runs as root, it takes its folder's owner and group. On Windows it inherits the folder's ACL as it is written.

## SSH

An agent's SSH decoy claims the persona's OpenSSH release and offers that distribution's algorithms, less those the agent does not implement ([SSH](protocol-decoys.md#ssh) says which, and what they give away).

The Docker sensor's SSH decoy is Cowrie. Its stock host name and its `ssh -V`, which disagrees with its own banner, are known tells. `install.sh` runs `deploy/cowrie-persona.sh`, which writes `cowrie.env` in the install directory once: a host name, a Debian 12 kernel and build string, and an OpenSSH build whose banner and `ssh -V` agree. Compose hands them to Cowrie as its `COWRIE_<SECTION>_<OPTION>` overrides. The choices are all Debian 12, because Cowrie's file system is its own Debian tree, which Deceptionfield does not change: `ls /home` and the files Cowrie serves are Cowrie's.

An install from before 0.2.4 has no `cowrie.env` until you write it: `sh "$DF_HOME/cowrie-persona.sh" "$DF_HOME/cowrie.env"` (after downloading the script from the release's `deploy/`), then `docker compose up -d cowrie`.

## Tarpits

A `tcp`, `http` or `https` listener with `tarpit: true` holds a connection instead of answering it, to cost a scanner time:

```yaml
listeners:
  - {id: ssh-pit, protocol: tcp, port: 2222, banner: "SSH-2.0-OpenSSH_9.2p1\r\n", tarpit: true}
  - {id: web-pit, protocol: http, port: 8080, tarpit: true}
```

- **tcp**: endlessh-style, a random line every 10 seconds before the version line, which never comes. The hit is recorded when the connection comes, with what the client sent first and the fact `tarpit: held`.
- **http**: the request is recorded and answered with its status line, then one header every 10 seconds and never the end of the headers.
- An agent holds at most 64 connections at once, each for at most 30 minutes; past that a connection is answered as usual. A stopped listener lets go of its connections at once.
- Off by default. Only agents hold tarpits (capability `tarpit`); the Docker sensor and older agents serve the listener as usual.

## The fingerprint suite

`tests/fingerprint/tells.json` lists strings that mark a decoy as a honeypot, each with where it comes from: stock values of Cowrie and Kippo, product names no real service sends, and the fixed values Deceptionfield's own decoys used before personas. Then:

- `agent/internal/listener/fingerprint_test.go` starts every protocol decoy under eight personas, probes each (the Kubernetes decoy through TLS, as a scanner reaches it; Docker, Elasticsearch, MySQL, MongoDB, Redis, POP3 and the Telnet shell with more than one question), and fails when an answer holds a tell, or when a decoy answers alike under every persona. A decoy whose answer carries no identity of the host (VNC's version line, vsftpd's greeting, an MQTT acknowledgement) is listed with the reason, and its answers are still checked for tells. The NTLM, SQL Server, Kubernetes and SIP identities have tests of their own.
- The same test compares the answers token by token: any run of 10 or more characters (a name, version, path or id) that is alike under all eight personas fails it, unless `constants` in `tells.json` lists it, with the reason every real install sends it (field and header names, Postfix's default extensions, the libevent every persona distro ships). A fixed value inside an answer that otherwise varies is caught this way. The current time is exempt.
- What decoys hold (containers, database rows, keys, mails, the shell's files) is compared over 200 personas: no answer, and no long part of one, may be common. Build numbers must be a maker's, and a web decoy's date must be HTTP's.
- The same file checks that personas are deterministic, never mix releases, and that fewer than 1% of 1,000 share every name and version with another.
- `tests/test_fingerprinting.py` checks the deploy files and Cowrie's identity.

The suite tests against tells that are known. It is not a third-party fingerprinting tool, and a determined attacker can still tell an emulated service from the real one by what it cannot do.

## Limits

- The kernel's own replies on a decoy host's address (ARP, ICMP) and the TCP stack's options are the agent's OS's.
- A persona's versions are not patched as time goes on; a persona drawn today claims the same versions next year.
- Cowrie's file tree and its emulated commands are Cowrie's.
