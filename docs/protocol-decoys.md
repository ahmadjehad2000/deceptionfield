# Protocol decoys

A protocol decoy is a fake server of a service intruders look for when they move through a network: a file share, a remote desktop, a directory, a database, a container host, a printer, a medical system, a model server. It speaks enough of its protocol to read who is signing in and how the client speaks, then refuses. Nothing legitimate connects to it, so one sign-in is an incident that names the account, its domain and the workstation it came from.

The [agent](agent.md) serves them on Windows, Linux and macOS, and the Docker sensor serves them through the same engine (it runs `deceptionfield-agent decoys` from its image), so there is one implementation of each protocol.

## The decoys

| Protocol | Default port | What it reads | What it answers |
|---|---|---|---|
| `smb` | 445 | The SMB dialects offered (SMB1 and SMB2/3), then an NTLM sign-in: user, domain, workstation, NTLM version and flags, the client's Windows version, and the challenge-response | `STATUS_LOGON_FAILURE` |
| `rdp` | 3389 | The `mstshash` cookie (a user name) and the protocols requested; with Network Level Authentication, TLS and CredSSP up to the NTLM sign-in | A client without NLA is told the server requires it; an NLA client's sign-in fails |
| `ldap` | 389 | An anonymous rootDSE search (answered as a domain controller), a simple bind's DN and password, a SASL (GSS-SPNEGO) or Sicily NTLM bind | `invalidCredentials` with the error a domain controller gives (`52e`) |
| `mssql` | 1433 | PRELOGIN, then LOGIN7: user, workstation, application, client library, database; a SQL login's password (obfuscated on the wire, so read back) or a Windows login's NTLM | Error 18456, `Login failed for user` |
| `mysql` | 3306 | HandshakeResponse: user, database, the client's connect attributes (library, version, OS, program) and the scramble of either method. With full authentication, the password's length and digest too, and the password itself with research capture | `ER_ACCESS_DENIED` (1045) |
| `redis` | 6379 | `AUTH` and `HELLO`, and the commands sent | `-NOAUTH` and `-WRONGPASS` |
| `telnet` | 23 | Telnet options, then login and password (three attempts) | `Login incorrect` |
| `ssh` | 22 | The client's version and HASSH, the user name, **every password tried** (an event each) and the fingerprints of the public keys offered | As sshd: `Permission denied`, and `Too many authentication failures` after six. [It never lets anyone in](#ssh) |
| `ftp` | 21 | `USER`, `PASS` and the commands sent | `530 Login incorrect.` |
| `snmp` | 161/udp | A v1 or v2c request's community string and the OIDs asked for; a v3 request's version | Nothing, as an agent does to a wrong community |
| `vnc` | 5900 | RFB version, security type and the VNC authentication response | `Authentication failure` |
| `git` | 9418 | The service and repository asked for, and the host header | `ERR access denied or repository not exported` |
| `kube-api` | 6443 | Over TLS: the requests, the user agent and a bearer token if one is presented | `/version`, `/api` and `/apis` as an API server; everything else 401 without a token and 403 with one |

### Data stores, containers and devices

| Protocol | Default port | What it reads | Without research capture | With it |
|---|---|---|---|---|
| `elasticsearch` | 9200 | The requests, the user agent, a Basic or bearer sign-in | 401 as a cluster with security on | An open 7.17 cluster: indices listed, a search returns a document. A search or scroll is `elasticsearch-data-dump`, a delete `elasticsearch-wipe`, a script calling the runtime `elasticsearch-script-exec` |
| `postgres` | 5432 | The startup parameters (user, database, application), then the password, asked for in clear | `28P01 password authentication failed` | Signed in as the persona's PostgreSQL; simple queries and prepared statements (what most drivers send) answered, over a few tables of an application and those the visitor makes; what `COPY ... FROM PROGRAM` would have printed can be read from the table. `COPY ... FROM PROGRAM` or a C function is `postgres-command-exec`; `pg_read_file` and large-object import and export `postgres-file-access` |
| `mongodb` | 27017 | The handshake (driver name), a SCRAM sign-in's user name, the commands | Handshake and `buildInfo` as MongoDB 6.0; everything else `Unauthorized`; sign-ins `AuthenticationFailed` | Databases and collections listed, a find returns documents, page after page (`mongodb-data-dump`); a drop, or an insert into a collection named like a ransom note, `mongodb-ransom` |
| `docker-api` | 2375 | The requests; a container's image, command and host mounts | `/_ping` and `/version` answered, the rest refused by an authorization plugin | An open daemon, with containers and images of the persona's own, and those the visitor fetches and makes; a container's command is answered by the decoy's shell, which runs nothing: a container create is `docker-container-create`, or `docker-host-escape` when it mounts a folder the host is run with (its root, `/etc`, the Docker socket and the like; `-v` or `--mount`) or is privileged; the mounts are the fact `mounts`; the URLs in its command are fetched by the [fetch worker](payload-fetching.md) |
| `mqtt` | 1883 | CONNECT: client id, protocol version, user name and password (in clear) | CONNACK *not authorized* | Accepted; subscriptions and publishes (topic and the start of the payload) recorded |
| `memcached` | 11211 | The text protocol's commands | `version` and `stats` answered, the rest `CLIENT_ERROR unauthenticated` | An open cache; `flush_all` is `memcached-flush` |
| `sip` | 5060/udp | Method, user agent, From and To, a digest sign-in's user name, the number dialed | A PBX's answers: OPTIONS 200, REGISTER and INVITE 401 or 403 | The same, and an INVITE to an outside number is `sip-toll-fraud` |
| `ipp` | 631 | The IPP operation, requesting user, job name, document format and size | Get-Printer-Attributes answered as an HP LaserJet; jobs refused | Jobs accepted and dropped unprinted |
| `dicom` | 104 or 11112 | The association: calling and called AE titles, the services asked for (by name), the implementation | Association rejected (calling AE title not recognized) | Accepted; C-ECHO answered; a find, move or get is recorded (`dicom-data-query`) and the association aborted |
| `hl7` | 2575 | MLLP-framed HL7 v2: sending application and facility, message type, version, segment names. **Never a segment's content**: no patient data is read | `MSA\|AR`, from the application and facility the banner names (`LAB\|MAIN`) or the persona's, at the time it is | `MSA\|AA`, the same way |
| `adb` | 5555 | The CNXN banner; an offered RSA key's comment (`user@host`) and fingerprint | AUTH: asks for a key | An Android TV box; shell commands recorded, a download in one is `adb-shell-exec` |
| `tr069` | 7547 | SOAP actions; a shell command in a SOAP value (the 2016 Mirai attack) | 401 Digest | Answered; the injection is `router-command-injection` |
| `smtp` | 25 or 587 | EHLO, AUTH PLAIN and LOGIN (in clear), sender and recipients | Sign-ins refused, relaying refused | Signed in; the message taken and never delivered; its subject, size and URLs recorded; an outside recipient without a sign-in is `smtp-open-relay` |
| `pop3` | 110 | USER and PASS (in clear), APOP's user | `-ERR [AUTH] Authentication failed.` | Two to four messages, from and to people of the persona's domain; what the client reads is recorded |

### AI model servers

| Protocol | Default port | What it reads | What it answers |
|---|---|---|---|
| `ollama` | 11434 | Models asked for, prompts, model pulls and deletes | `Ollama is running`, one or two models, version. A prompt to one of them gets a refusal in fixed text with research capture, word by word as Ollama streams it; any other model, or no research capture, *model not found*. The prompt is on record either way. A pull, push, create or delete is `ai-model-tampering` (a model from another registry names its URL) |
| `openai-api` | 8000 | The API key (a bearer token), the model, chat and completion messages | As vLLM: 401 without a key, or without research capture; with both, models listed and a completion of fixed text |
| `comfyui` | 8188 | Workflows sent to `/prompt` (node types, and with research capture their text inputs); custom node installs | As ComfyUI 0.3: system stats, queue, a prompt id. A custom node install through ComfyUI-Manager is refused and recorded (`comfyui-node-install`) |

A prompt always records the model and the prompt's length. Its text is kept only with research capture, as the session's commands (redacted as every command is); without it nothing of what was asked is kept. The decoys never run a model.

Add one to a sensor's plan as a listener with that protocol, for example `{"id": "files", "protocol": "smb", "port": 445}`. A listener's `banner` names the host the decoy claims to be (`FS01`) or its domain and host (`CORP\FS01`); without one, the decoy claims its [persona](fingerprinting.md#personas)'s. Two decoys read it otherwise: `mysql` as the server's version, and `hl7` as the application and facility it answers from (`LAB|MAIN`).

**MySQL's version decides how it signs a client in**, as it does on a real server. `8.0` and later offers `caching_sha2_password` and TLS with the certificate a new server makes itself; MariaDB (`10.11.6-MariaDB`) and older versions offer `mysql_native_password`. Set `banner: "8.4.3"` to match the servers you run. A planted password is recognised with either method, and a client that starts with the other one is switched, as a server does.

**UDP decoys (`sip`, `snmp`) answer from the address that was asked**, on a host with any number of addresses. A repeat within 10 seconds is answered but not recorded again; a sign-in or an attack that was not seen yet always is, up to 1,024 sign-ins of one sender in 10 seconds. How many more there were comes in one event after them (`more_sign_ins`). One sender gets at most 64 answers in 10 seconds, so a forged address cannot turn the decoy against someone else.

### SSH

From 0.2.4 an agent serves an SSH decoy itself (`{"id": "ssh", "protocol": "ssh", "port": 22}`). It is what [breadcrumbs](breadcrumbs.md) that lead to SSH need: history lines, SSH configs, PuTTY and WinSCP sessions. A planted password tried on it is `breadcrumb-followed`, critical, and names the host it was read on.

- **It refuses everybody but one:** whoever comes with a planted password that leads to it, while the client has [trails](trails.md) and research capture is on. They get the fake shell that the Telnet decoy has: as the user they signed in as, with that user's rights, for 20 minutes at most. Single commands (`ssh host command`) and a terminal work. Forwarding and file transfer are refused, and the request is on record. To record whoever guesses a password, use [Cowrie](research.md#ssh-cowrie), which the Docker sensor serves as `ssh`.
- It claims the persona's OpenSSH release, and keeps an RSA, an ECDSA and an Ed25519 host key of its own per persona in the agent's state folder, so a scanner that remembers host keys sees the same server after a restart. A `banner` such as `SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3` names another release.
- A wrong password takes about two seconds, as it does with PAM. A connection lasts two minutes at most.
- **What a specialist can tell:** three things that recent OpenSSH offers by default are missing: the post-quantum exchange, the ChaCha20 cipher and the UMAC codes. It reads as an sshd whose administrator limited its algorithms. `nmap`, `hydra` and OpenSSH itself take it for the real one.
- **The host's own sshd** has port 22 on most Linux hosts. Serve the decoy on addresses the real one does not use (`listen_on`, with `ListenAddress` in `sshd_config`), on a [decoy host's address](decoy-hosts.md), or on another port that the breadcrumb names.

### A web decoy over HTTPS

From 0.2.5 an agent serves the web decoy over HTTPS too: `{"id": "portal", "protocol": "https", "port": 443}` in the plan, with the same pages, evidence and alerts as `http`. An older agent is not sent it. A page belongs to one listener; to have it on both ports, place it twice, once for each.

- **The certificate** is the agent's own, made once for each persona: it carries the server's name (`host.domain.local`), looks some months old, lasts two years and stays the same after a restart. It is self-signed, as on many internal servers, so a browser warns as it would there. It speaks TLS 1.2 and 1.3.
- **Your own certificate**, for a decoy with a real name: put `LISTENER.crt` (the certificate, then its chain) and `LISTENER.key`, both PEM, in `tls/own/` in the agent's state folder (`/etc/deceptionfield-agent/tls/own/portal.crt` on Linux), readable by its owner only. The private key never goes through the manager. The agent looks at the files every ten seconds, so a renewal needs no restart. For certbot, a deploy hook does it:

  ```sh
  #!/bin/sh
  # /etc/letsencrypt/renewal-hooks/deploy/decoy.sh
  install -d -m 700 /etc/deceptionfield-agent/tls/own
  install -m 600 "$RENEWED_LINEAGE/fullchain.pem" /etc/deceptionfield-agent/tls/own/portal.crt
  install -m 600 "$RENEWED_LINEAGE/privkey.pem" /etc/deceptionfield-agent/tls/own/portal.key
  ```

- **Files that don't work** (one missing, expired, not a pair) never take the decoy down: it serves with the agent's certificate, and the agent's Status tab says what is wrong.
- A public certificate is listed in the public Certificate Transparency logs within minutes, and robots read those: the name gets visits at once. That is useful for an internet decoy, and a reason not to use a name that says what it is.
- **What is no hit**: a connection without a request, a TLS handshake that nothing follows, or plain HTTP on this port, as with `http`.
- **What a specialist can tell**: the TLS answers are Go's, not nginx's or IIS's. A scanner that fingerprints TLS servers (JARM) sees the difference; a browser does not.

## Ports

A plan may use any port from 1. A port below 1024 goes only to an agent that says it can bind one (`privileged-ports`: the agent as root on Linux, and on Windows and macOS any agent). An older agent is sent only the decoys it says it serves; the manager leaves the others out of its plan, and its health shows the listener as not supported.

On a Windows endpoint, Windows itself holds 445 (SMB) and usually 3389 (Remote Desktop): the decoy reports `Bind or TLS setup failed`. Put SMB and Remote Desktop decoys on a Linux agent or on a host that does not use those services, or choose another port. The Docker sensor runs as an unprivileged user and binds ports from 1024 only.

## What a connection leaves behind

- **Every sign-in tried is an event of its own**, on every decoy, up to 64 before the last of one connection. The last one's event carries the session.
- **Nothing a client sends can keep its hit from being recorded.** What is too much is cut: at most 64 commands, 16 URLs and 16 file names of a session, and the terminal recording to what the record has room for.
- **A web request of any size is recorded**: its line, its sign-in and the first 64 KB of its body; the fact `body_bytes` says how large it was. One that breaks off half-way is recorded as far as it came.

## What a sign-in raises

| Rule | Severity | When |
|---|---|---|
| `decoy-lateral-movement` | critical | A Windows domain account (NTLM with a domain) signed in to a decoy SMB, Remote Desktop, LDAP or SQL Server |
| `breadcrumb-followed` | critical | The password is a planted one: a breadcrumb's or a honey account's (matched by the manager, see below) |
| `decoy-exploit-attempt` | critical | With research capture: the commands of a known attack (Redis `CONFIG SET dir`, `SLAVEOF`, `MODULE LOAD`, SQL file access, an FTP `SITE` command, and every attack named in the tables above) |
| `password-spray-detected` | high | The same password against at least five user names on the client's decoys in a day, or on decoys of at least three clients |
| `decoy-credential-tried` | high | Any other sign-in |
| `medical-device-probed` | high | A client that spoke DICOM or HL7 to a decoy |
| `kube-api-probed` | medium | A request to a decoy Kubernetes API |
| `ai-api-prompt-captured` | medium | A prompt or workflow sent to a decoy model server (Ollama, OpenAI-compatible, ComfyUI) |
| `printer-probed` | medium | A client that spoke IPP to a decoy printer |
| `decoy-host-contacted` | medium | A connection to a decoy on a [decoy host](decoy-hosts.md) address, even one that sends nothing |
| `decoy-service-data` | low | A client that spoke to a decoy without signing in |

## What is kept of a password

The agent sends a password's length, the first 8 hex digits of its SHA-256 and its shape: its classes of character and a mask such as `Ullllldd!`. The manager stores the digest under a key of its own, so it is a fingerprint: equal for a repeat of the same password, on any client, and useless for testing a word list. It also says whether the password is one of the 10,000 most common.

With [research capture](research.md) (the default) the agent also sends the cleartext of a password its protocol carries in clear: FTP, Telnet, Redis, LDAP simple bind, SQL Server, SNMP, HTTP, PostgreSQL, MQTT, SMTP and POP3. The manager encrypts it at once and shows it only through an audited reveal.

NTLM, MySQL and VNC never send a password: they answer a challenge. Windows sends the signed-in user's NTLM response to any server it is pointed at, so it is a crackable hash of a real employee's password. The agent passes the challenge and the response to the manager, which tests them at once against the client's honey and breadcrumb passwords, keeps only whether one matched and an HMAC of the response under its own key (without the challenge, so it cannot be cracked even with the key), and drops the rest. Neither the response nor the challenge is ever stored, logged, exported or sent on.

## Client fingerprints

Each decoy writes a fingerprint of how the client spoke (`tool_fingerprint`: 16 hex digits over, for example, the SMB dialects, NTLM flags and Windows version, or MySQL's capability flags and connect attributes). It is the same for every client built the same way, and the evidence names the tool when the fingerprint is a known one: impacket, Samba's smbclient, nmap, ldapsearch, the MySQL client and others measured against these decoys (`deceptionfield/data/client_fingerprints.json`).

## Seen by nmap

`nmap -sV` identifies the decoys as the services they claim to be: the SMB decoy negotiates SMB 3.0.2, the LDAP decoy answers a rootDSE as a domain controller, the MySQL decoy greets with its persona's MySQL version, the Redis decoy refuses as Redis does, and from 0.2.8 the web decoy is the nginx, Apache or IIS of its persona, with that server's own error pages, and the Telnet decoy a Linux telnetd. CI scans 14 of them on each change (`tests/test_nmap_e2e.py`). A scan that only connects raises nothing; a probe that sends data raises `decoy-service-data`.

Each sensor's decoys claim their own OS, versions and names (their persona), so no two deployments answer alike, and `tarpit: true` holds a tcp, http or https listener's connections instead: see [Fingerprint resistance](fingerprinting.md).
