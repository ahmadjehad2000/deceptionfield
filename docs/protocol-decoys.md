# Protocol decoys

A protocol decoy is a fake server of a service intruders look for when they move through a network: a file share, a remote desktop, a directory, a database. It speaks enough of its protocol to read who is signing in and how the client speaks, then refuses. Nothing legitimate connects to it, so one sign-in is an incident that names the account, its domain and the workstation it came from.

The [agent](agent.md) serves them on Windows, Linux and macOS, and the Docker sensor serves them through the same engine (it runs `deceptionfield-agent decoys` from its image), so there is one implementation of each protocol.

## The decoys

| Protocol | Default port | What it reads | What it answers |
|---|---|---|---|
| `smb` | 445 | The SMB dialects offered (SMB1 and SMB2/3), then an NTLM sign-in: user, domain, workstation, NTLM version and flags, the client's Windows version, and the challenge-response | `STATUS_LOGON_FAILURE` |
| `rdp` | 3389 | The `mstshash` cookie (a user name) and the protocols requested; with Network Level Authentication, TLS and CredSSP up to the NTLM sign-in | A client without NLA is told the server requires it; an NLA client's sign-in fails |
| `ldap` | 389 | An anonymous rootDSE search (answered as a domain controller), a simple bind's DN and password, a SASL (GSS-SPNEGO) or Sicily NTLM bind | `invalidCredentials` with the error a domain controller gives (`52e`) |
| `mssql` | 1433 | PRELOGIN, then LOGIN7: user, workstation, application, client library, database; a SQL login's password (obfuscated on the wire, so read back) or a Windows login's NTLM | Error 18456, `Login failed for user` |
| `mysql` | 3306 | HandshakeResponse: user, database, the client's connect attributes (library, version, OS, program) and the `mysql_native_password` scramble | `ER_ACCESS_DENIED` (1045) |
| `redis` | 6379 | `AUTH` and `HELLO`, and the commands sent | `-NOAUTH` and `-WRONGPASS` |
| `telnet` | 23 | Telnet options, then login and password (three attempts) | `Login incorrect` |
| `ftp` | 21 | `USER`, `PASS` and the commands sent | `530 Login incorrect.` |
| `snmp` | 161/udp | A v1 or v2c request's community string and the OIDs asked for; a v3 request's version | Nothing, as an agent does to a wrong community |
| `vnc` | 5900 | RFB version, security type and the VNC authentication response | `Authentication failure` |
| `git` | 9418 | The service and repository asked for, and the host header | `ERR access denied or repository not exported` |
| `kube-api` | 6443 | Over TLS: the requests, the user agent and a bearer token if one is presented | `/version`, `/api` and `/apis` as an API server; everything else 401 without a token and 403 with one |

Add one to a sensor's plan as a listener with that protocol, for example `{"id": "files", "protocol": "smb", "port": 445}`. A listener's `banner` names the host the decoy claims to be (`FS01`) or its domain and host (`CORP\FS01`).

## Ports

A plan may use any port from 1. A port below 1024 goes only to an agent that says it can bind one (`privileged-ports`: the agent as root on Linux, and on Windows and macOS any agent). An older agent is sent only the decoys it says it serves; the manager leaves the others out of its plan, and its health shows the listener as not supported.

On a Windows endpoint, Windows itself holds 445 (SMB) and usually 3389 (Remote Desktop): the decoy reports `Bind or TLS setup failed`. Put SMB and Remote Desktop decoys on a Linux agent or on a host that does not use those services, or choose another port. The Docker sensor runs as an unprivileged user and binds ports from 1024 only.

## What a sign-in raises

| Rule | Severity | When |
|---|---|---|
| `decoy-lateral-movement` | critical | A Windows domain account (NTLM with a domain) signed in to a decoy SMB, Remote Desktop, LDAP or SQL Server |
| `breadcrumb-followed` | critical | The password is a planted one: a breadcrumb's or a honey account's (matched by the manager, see below) |
| `decoy-exploit-attempt` | critical | With research capture: the commands of a known attack (Redis `CONFIG SET dir`, `SLAVEOF`, `MODULE LOAD`, SQL file access, an FTP `SITE` command) |
| `password-spray-detected` | high | The same password against at least five user names on the client's decoys in a day, or on decoys of at least three clients |
| `decoy-credential-tried` | high | Any other sign-in |
| `kube-api-probed` | medium | A request to a decoy Kubernetes API |
| `decoy-host-contacted` | medium | A connection to a decoy on a [decoy host](decoy-hosts.md) address, even one that sends nothing |
| `decoy-service-data` | low | A client that spoke to a decoy without signing in |

## What is kept of a password

The agent sends a password's length, the first 8 hex digits of its SHA-256 and its shape: its classes of character and a mask such as `Ullllldd!`. The manager stores the digest under a key of its own, so it is a fingerprint: equal for a repeat of the same password, on any client, and useless for testing a word list. It also says whether the password is one of the 10,000 most common.

With [research capture](research.md) (the default) the agent also sends the cleartext of a password its protocol carries in clear: FTP, Telnet, Redis, LDAP simple bind, SQL Server, SNMP and HTTP. The manager encrypts it at once and shows it only through an audited reveal.

NTLM, MySQL and VNC never send a password: they answer a challenge. Windows sends the signed-in user's NTLM response to any server it is pointed at, so it is a crackable hash of a real employee's password. The agent passes the challenge and the response to the manager, which tests them at once against the client's honey and breadcrumb passwords, keeps only whether one matched and an HMAC of the response under its own key (without the challenge, so it cannot be cracked even with the key), and drops the rest. Neither the response nor the challenge is ever stored, logged, exported or sent on.

## Client fingerprints

Each decoy writes a fingerprint of how the client spoke (`tool_fingerprint`: 16 hex digits over, for example, the SMB dialects, NTLM flags and Windows version, or MySQL's capability flags and connect attributes). It is the same for every client built the same way, and the evidence names the tool when the fingerprint is a known one: impacket, Samba's smbclient, nmap, ldapsearch, the MySQL client and others measured against these decoys (`deceptionfield/data/client_fingerprints.json`).

## Seen by nmap

`nmap -sV` identifies the decoys as the services they claim to be: the SMB decoy negotiates SMB 3.0.2, the LDAP decoy answers a rootDSE as a domain controller, the MySQL decoy greets as MySQL 8.0.36, the Redis decoy refuses as Redis 7.2 does. A scan that only connects raises nothing; a probe that sends data raises `decoy-service-data`.
