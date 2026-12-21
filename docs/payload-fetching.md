# Payload fetching

An intruder who gets into a research decoy usually tries to download something: `wget http://…/x.sh`, `curl … | sh`, a Redis `SLAVEOF` pointing at a rogue master. The decoy never fetches it. It records the URL (see [Research capture](research.md)), and the **fetch worker** fetches it in a way that keeps the intruder from learning who asked. The file says what the intruder meant to run on a real host and where it would report to.

## How it reaches the server

The fetch worker (`deceptionfield fetch-worker`, compose profile `fetch`) runs on a network with no route out. Its only way out is the egress set in **Settings, Payload fetching** (or `[fetch]` in `manager.toml`):

| `[fetch] egress` | What the intruder's server sees |
|---|---|
| `"tor"` (the default) | A Tor exit. The bundled `tor` service resolves the name too, so no DNS lookup leaves this host either. |
| `"socks5://host:port"` | Your proxy: a VPS or a VPN gateway you run. It resolves the name; its own network policy applies. |
| `"direct"` | This host's own address. Refused unless `allow_direct = true`. The name is resolved here, every address is checked, and the connection goes to the address that was checked. |

```toml
[fetch]
enabled = true
egress = "tor"
# urlhaus_key_file = "urlhaus.key"        # abuse.ch Auth-Key: look the hash up at URLhaus
# virustotal_key_file = "virustotal.key"  # look the hash up at VirusTotal
```

`install.sh` turns fetching on (`DF_FETCH=1`, the default): it writes `[fetch] enabled = true`, creates `samples/` and adds the `fetch` profile to `.env`. The `tor` service is built on first start from a pinned Alpine image with Alpine's own `tor` package: there is no third-party image.

## What is refused

Whatever the egress:

- Only `http` and `https`. An `ftp://` or `tftp://` URL is recorded with the reason and not fetched.
- A host that is an IP address must be a public one: private, loopback, link-local, metadata (`169.254.169.254`), reserved and unspecified addresses are refused. So are `localhost`, names without a dot and names under `.local`, `.internal`, `.localhost`, `.lan` and `.home.arpa`.
- Each redirect is checked the same way, and at most 5 are followed.
- At most 10 MB and 30 seconds.
- A URL fetched within the last 24 hours is not fetched again: the new request is recorded as a repeat.

The request carries the User-Agent of the tool the intruder named (wget's, or curl's when the command ran curl), so the server answers as it answered them. TLS certificates are not checked: the server is the intruder's, and nothing here trusts it.

## What is kept

The payload is never run, unpacked or rendered. The worker keeps:

- its SHA-256, SHA-1 and MD5 and its size;
- its type from its first bytes (ELF, PE, Mach-O, script, archive, web page, text, data) and, for an executable, its architecture;
- the URLs, public IPv4 addresses and domains in its printable strings (64 of each at most), without fetching any of them;
- with a key file for either, what URLhaus and VirusTotal say of its SHA-256. Only the hash is sent, through the same egress; the file is never uploaded.

The file itself is kept gzipped as `samples/<sha256>.bin.gz`, readable by its owner only. An MSSP admin downloads it from the finding's evidence (**Download payload**) or with `GET /api/v1/payloads/{sha256}`; it is served as `application/octet-stream`, named `.sample.gz`, and each download is in the audit log. It is live malware: open it only in an isolated analysis machine.

The fetch worker removes the files after `[research] retention_days` (30 by default); the hashes and what was learned of them stay.

## The finding

A retrieved payload raises `payload-retrieved` (high, ATT&CK T1105, Ingress Tool Transfer) on the source's incident. Its evidence has the URL, the hashes, the type, what the file points at and the lookups.

## Limits

- Some servers refuse Tor exits, or serve a harmless file to anyone but their victims. A fetch that fails says why; switch the egress to your own proxy if Tor is refused.
- The worker fetches what the URL serves now, which can differ from what it served the intruder.
- Fetching contacts the intruder's server. Tor keeps your address out of it; it does not make the contact invisible. Set `DF_FETCH=0` at install, or turn off **Settings, Payload fetching, Fetch payloads** (`[fetch] enabled = false`), where no contact at all is wanted.

## Upgrading from 0.2.3

Fetching is off on an upgraded host. To turn it on: create `samples/` in the deployment directory and give it to the container user (`sudo chown 10001:10001 samples`), add `COMPOSE_PROFILES=fetch` to `.env`, run `docker compose up -d`, then turn on **Settings, Payload fetching, Fetch payloads** (or add `[fetch]` with `enabled = true` to `manager/manager.toml`).
