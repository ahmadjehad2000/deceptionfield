# Canary tokens

A canary token is a URL or a hostname you plant where no agent or decoy listener can go: a wiki page, a password manager entry, a mail folder, a config file on a host you do not manage. When someone requests the URL or resolves the hostname, the manager raises a `canary-token-triggered` finding on the token's client and site. It appears in the same findings list, evidence page and handoff packet as every other decoy.

A token can also be a honey credential or a honey account whose use shows up in a provider's log rather than at the manager: see [Cloud tripwires](cloud-tripwires.md) and [Identity tripwires](identity-tripwires.md). Lures for AI agents (a decoy MCP server, a honey LLM key, canary documents, a decoy agent card) are tokens as well, served by the same listener: see [AI-agent tripwires](ai-agent-tripwires.md).

Create, copy, disable and re-enable tokens on the client page in the [console](console.md#canary-tokens) or through the [API](api.md#canary-tokens). Client admins and MSSP admins can manage them.

## URL tokens

A URL token is `<base>/c/<ident>`, served by the manager itself. Anything may follow the ident (`<base>/c/<ident>/q3-payroll.pdf`), so the link can look like a document. The base is `DF_CANARY_BASE_URL` if set, else the public address (`public_url`, Settings, Reachability; see [Configuration](configuration.md#manager)), else the address the console was opened on. Set `DF_CANARY_BASE_URL` to give tokens a less obvious host name that reaches the same manager through your proxy, and list that host name in `hosts` in the manager config.

- `GET` and `HEAD` are answered; every other method gets the same 405.
- The answer is either a 1x1 transparent GIF (`gif`, the default, for use as a web bug in a page or a mail) or a plain 404 page (`notfound`, which looks like a dead link).
- No session, no CSRF check and no cookie are involved, and every answer carries `Cache-Control: no-store`.
- An unknown, malformed, disabled or DNS ident gets exactly the answer of a `notfound` token, and a disabled `gif` token still answers the GIF. No answer tells whether a token exists or is enabled.
- The hit is recorded after the answer has been sent, by a background recorder in the manager process.

## DNS tokens

A DNS token is the hostname `<ident>.<zone>`, and any name ending in it (`backup.<ident>.<zone>`) triggers it too. Whoever resolves it makes their resolver ask the zone's name server: the `canary-dns` process. DNS tokens need a zone delegated to that process (below); until `DF_CANARY_DNS_ZONE` is set the console shows "DNS tokens need a delegated zone" and the API refuses DNS tokens with a 422.

`canary-dns` is a small authoritative UDP responder (Python standard library only). It:

- answers only for its zone, with no recursion (RA is never set) and no outbound traffic; a name outside the zone gets REFUSED with no records;
- answers the apex SOA and NS queries a delegated zone needs, and an A query for an in-zone NS host when `DF_CANARY_DNS_NS_ADDRESS` is set;
- answers every other name in the zone the same way, token or not: NOERROR, no answer, the zone's SOA (a wildcard NODATA). No reply says whether a token exists, and no reply waits on the database;
- drops malformed packets without replying: over 512 bytes, a response bit, an opcode other than QUERY, other than one question, answer or authority records, more than one additional record (one EDNS OPT is accepted and ignored), compression pointers in the question, a label over 63 or a name over 255 bytes, a class other than IN, truncated or trailing bytes;
- never sends more than the query plus the zone's SOA record (at most 200 bytes, checked at start), and never more than 512 bytes. That still amplifies: a short query of about 35 bytes can get a reply of about 130, roughly 4 times its size, so a forged source address can reflect some traffic at a victim. There is no per-source rate limit in `canary-dns`; put a rate limit on UDP port 53 in front of it (a firewall rule such as an iptables `hashlimit`, or your provider's) and open the port only as widely as the delegation needs.

A name whose label left of the zone looks like an ident is a candidate hit. `canary-dns` keeps the idents of the active DNS tokens in memory, loaded before its first answer and reloaded from the database every 10 seconds by a background thread, and queues only hits for those; a flood of made-up idents never reaches the recorder. So a token created moments ago starts recording within 10 seconds, and a failed reload keeps the last list. Until a first load succeeds no DNS hit is recorded at all (the list is unknown, not empty). A run of failed loads is logged once, naming only the error's class, and the recovery once.

### Delegate a zone

Pick a subdomain of a domain you control that is used for nothing else, such as `canary.example.com`. At the parent zone (`example.com`) add NS records for it, plus a glue A record when the name server is inside the new zone:

```
canary.example.com.        3600  IN  NS  ns1.canary.example.com.
ns1.canary.example.com.    3600  IN  A   203.0.113.10
```

Here `203.0.113.10` is a public IPv4 address where UDP port 53 reaches `canary-dns`. A second NS record (another address, or the same host under a second name) makes the delegation sturdier; `canary-dns` takes one or two NS names. If your name server's name is outside the zone (`dns1.example.net`), no glue is needed and `DF_CANARY_DNS_NS_ADDRESS` stays unset.

Then set:

```sh
DF_CANARY_DNS_ZONE=canary.example.com
DF_CANARY_DNS_NS=ns1.canary.example.com
DF_CANARY_DNS_NS_ADDRESS=203.0.113.10
DF_CANARY_DNS_PUBLISH=203.0.113.10:53
```

Check the delegation from outside with `dig +trace <ident>.canary.example.com`: the last step should come from your address with status NOERROR and an SOA in the authority section.

### Settings

All are environment variables. The manager reads `DF_CANARY_DNS_ZONE` and `DF_CANARY_BASE_URL`; `canary-dns` reads the `DF_CANARY_DNS_*` ones. The link base can also be set in **Settings, Reachability, Canary link base**, which the variable, when set, pins. See also [configuration](configuration.md#canary-tokens).

**A password for bait.** The password of a planted account or secret is meant to be found, so it must be used nowhere else. The console says so when one looks chosen by a person (a word, a year, a pattern, or short), also of tokens made earlier, and **Make one up** gives one nobody uses. It judges the look only: it cannot know whether a password is in use, and about 3 in 100 random ones look chosen to it.

**An address for one client.** A link fires only where its address can be reached. For a client whose network cannot reach the usual one, an MSSP admin sets **Address of canary links** on the client's **Settings** tab (or `PUT /api/v1/clients/{slug}/canary-address`): `http://` or `https://`, a port and a path if you need them. It must lead to this manager, through your proxy or a forwarded port; the manager answers to that name by itself. Links, files, QR codes, kubeconfigs and lures for AI agents of that client carry it from then on. **What is planted already keeps the old address**: download it and plant it again. Then open one link from where it is planted and see the hit arrive: nothing else proves that it can. DNS tokens and email addresses use the zone and are not affected.

| Variable | Default | Meaning |
|---|---|---|
| `DF_CANARY_DNS_ZONE` | unset | The delegated zone. Lower-cased, a trailing dot dropped; a hostname of at most 226 characters, so `<ident>.<zone>` stays within 253. Unset: no DNS tokens, and `canary-dns` exits 1 with one line. An invalid value stops the manager at start |
| `DF_CANARY_BASE_URL` | unset | The base of URL tokens, such as `https://cdn-assets.example.com`; else `public_url`, else the request's address. A client's own address goes first |
| `DF_CANARY_DNS_BIND` | `0.0.0.0:53` | Where `canary-dns` listens, `HOST:PORT` or `[V6]:PORT` (`--bind` wins). The Compose service listens on 5353 inside the container |
| `DF_CANARY_DNS_NS` | `ns1.<zone>` | One or two name server names, separated by commas or spaces |
| `DF_CANARY_DNS_HOSTMASTER` | `hostmaster.<zone>` | The SOA's responsible-person name |
| `DF_CANARY_DNS_NS_ADDRESS` | unset | The IPv4 address answered for an in-zone NS host (the glue address) |
| `DF_CANARY_DNS_PUBLISH` | `127.0.0.1:5353` | Compose only: the host address and port published for `canary-dns`. Set it to `<public address>:53` for a delegated zone |

### Run it with Compose

`canary-dns` is a Compose service in the `dns` profile. Put the variables above in `$DF_HOME/.env` (the manager needs `DF_CANARY_DNS_ZONE` too, to create DNS tokens), then:

```sh
docker compose --project-directory "$DF_HOME" up -d manager
docker compose --project-directory "$DF_HOME" --profile dns up -d canary-dns
```

The service reads the manager's config read-only and runs with a read-only file system, no capabilities and `no-new-privileges`. It is on two networks: `database` (internal, shared with PostgreSQL, the manager and the worker) and its own `dns` network, which is not internal because Docker cannot publish a port from an internal network. No other service joins `dns`. The isolation comes from the code: `canary-dns` only answers on its socket and opens no outbound connection other than to the database. It listens on 5353 in the container, so it needs no privilege; Docker publishes it on `DF_CANARY_DNS_PUBLISH`. It restarts on failure at most 5 times, so a missing zone stops it instead of looping. Open UDP port 53 to it in your firewall.

## File tokens

A file token is a file to download from the token's row (**Download**) and plant. It is built when you download it, with the token's address in it and the same decoy text for every token of its kind: the token's label, your note on where you planted it, is never in the file.

| Kind | The file | It calls home when | Rule |
|---|---|---|---|
| Word document (`word_doc`) | `.docx` with a linked picture | Word opens it and loads the picture: not in Protected View, which files from mail or the internet open in | `doc-token-opened` (high) |
| Excel workbook (`excel_doc`) | `.xlsx` with a linked picture | Excel opens it and loads the picture, as above | `doc-token-opened` |
| PDF document (`pdf_doc`) | `.pdf` with an open action | a reader follows the action: Acrobat asks first, browser viewers never follow it | `doc-token-opened` |
| Cloned-site script (`web_clone`) | `beacon.js` | a copy of your site runs it on a host name not in its `allowed` list; the hit names that host | `canary-token-triggered` |
| QR code (`qr_code`) | PNG of the token's link | the code is scanned and followed | `canary-token-triggered` |
| Windows folder (`win_folder`) | `desktop.ini` | Explorer shows the folder and looks up its icon, naming user, computer and domain | `canary-token-triggered` |
| Sensitive command (`sens_cmd`) | `.reg` file | the watched program (`whoami.exe`) exits and Windows runs the monitor, naming user and computer | `canary-token-triggered` |
| WireGuard configuration (`wireguard`) | `.conf` | `wg-quick` brings the tunnel up and resolves its endpoint | `canary-token-triggered` |
| MySQL dump (`sql_dump`) | `.sql` | it is imported into MariaDB, or MySQL before 8.4, as a user that may set up replication | `canary-token-triggered` |
| Kubeconfig (`kubeconfig`) | `kubeconfig` with a bait token | a client uses it: every request reaches the token's decoy Kubernetes API at `<base>/k/<ident>` | `k8s-honey-credential-used` (critical) with the bait token, `kube-api-probed` (medium) without |
| Email address (`email`) | none: plant `<ident>@<zone>` | mail arrives for it at the canary SMTP service | `email-token-received` (medium) |

A **web app trap** (`web_trap`) is not a file: it is decoy routes, a honey cookie and a honey form field inside your own web application, reported by a middleware through `POST /w/<ident>/event`. See [Web app deception](web-deception.md).

The document, script and QR tokens call home through the URL token path (`/c/<ident>/…`), and an Office document's picture is answered with the 1x1 GIF. The folder, command, WireGuard and dump tokens call home through DNS, so they need the delegated zone and `canary-dns`. A hit's labels left of the ident (`alice.ws-17.corp.ini.<ident>.<zone>`) are kept, which is how a folder or command token names the user and computer.

**Decoy Kubernetes API.** It answers `/version` to anyone, the discovery documents (`/api`, `/apis`) to the bait token, and `403 Forbidden` for every resource, as a cluster does for an account that may do nothing; without the bait token, `401`. A hit keeps the method, the path and whether the bait token was presented, never a presented token.

**Email tokens.** Run the canary SMTP service (`docker compose --profile email up -d canary-smtp`), publish it on port 25 (`DF_CANARY_SMTP_PUBLISH=0.0.0.0:25`), and point the zone's MX record at this host. It accepts mail only for active email tokens' addresses (550 for any other) and relays nothing. Of a message it keeps the envelope sender, the sending server's HELO name and address, and the subject, each cut to 120 characters; it reads the body only to find its end and keeps none of it.

Not offered: a credit-card token. Card use can only be seen through a card issuer, and a token that cannot see its use would only pretend to.

## What a hit records

| | URL hit | DNS hit |
|---|---|---|
| Source | The socket peer of the request (`REMOTE_ADDR`) | The resolver that asked |
| Detail | Method; the path after the ident; the query parameter names (at most 20, each at most 64 characters); the user agent; the referer as scheme, host and path; `Accept-Language`, `X-Forwarded-For` as received and `Via` when sent. Text is cut at 256 characters | The query name (at most 253 characters), the query type and the labels left of the ident |

What a hit never records: cookies, the `Authorization` header, query parameter values, the referer's query, fragment or user name and password, and any other header. Values in a query string can carry secrets from whoever triggered the token, so only the names are kept. Request data is never written to the log either: a failure is logged by its error class only.

**The source address.** For a URL hit it is the address that connected to the manager. Behind a reverse proxy or a load balancer that is the proxy's address, unless the proxy is listed under **Settings, Reachability, Trusted proxies** (the bundled Caddy and tunnel set theirs; see [Reachability](reachability.md)): then it is the right-most `X-Forwarded-For` address, the one that proxy appended. The rest of `X-Forwarded-For` is kept as evidence only (as received, it can be forged). For a DNS hit the source is always a resolver (the target's own, their ISP's or a public one), not the person who looked the name up, and the finding says so.

On a Compose install the bundled Caddy and tunnel are trusted already (`DF_TRUSTED_PROXIES` in `compose.yaml`). Addresses you add under **Trusted proxies** are added to those, and the setting shows the whole list **In effect**.

**Link previews.** Chat and mail services fetch links to draw a preview, which also triggers a URL token. A preview is not suppressed, because it means someone pasted the token into that service; the evidence says "link preview by <service>", and the attribution says the user agent names that service's fetcher, so the address is likely the service's. The user agent is chosen by the client and can be forged, so this is a likely reading, not proof. Previews are told by user agent from a fixed table: Slack (`Slackbot-LinkExpanding`, `Slack-ImgProxy`), Microsoft Teams (`SkypeUriPreview`), Microsoft Outlook or Teams (`MicrosoftPreview`), Discord, Telegram, WhatsApp, Facebook, X (`Twitterbot`), LinkedIn and Mattermost. Outlook Safe Links has no user agent of its own and is not matched: its fetches look like any other client's.

**Rate cap.** Per token and source, the first hit in a 60 second window becomes an observation and a finding. Later hits in that window are folded into it: they count in the token's hits and show as "+N folded" in the console and "+N more within 60 s" on the evidence page. A disabled token records nothing. On a full site a hit makes room for itself: see [How much is kept](architecture.md#how-much-is-kept).

**Recording.** Hits are recorded off the request (or DNS answer) path by a background recorder that holds at most 1000 waiting hits. When that queue is full a hit is dropped and counted, with a warning at most once a minute. Hits still waiting when a process exits are lost: on a clean stop (`SIGTERM`, `docker compose stop`) `canary-dns` spends up to 5 seconds recording them first, but a hard kill or a crash loses them, and the manager does not wait.

**Privacy.** Hit records hold IP addresses, user agents and host names of whoever triggered a token, who may be a bystander (a mail scanner, a colleague, a preview bot). They live in the manager database with the other observations, under the site's retention and quota, and are visible to anyone who can see that site's findings. The token's label (your note on where it is planted) is visible to the same people, on the evidence page and in the handoff packet, so write labels you are content for the site's viewers to read; it is never shown to the person who triggers the token and never written to the audit log. The token's ident is the observation's placement, so it appears in exports to your destinations (SIEM, archive) like any placement id.
