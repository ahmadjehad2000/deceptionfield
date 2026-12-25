# Reachability

A URL token, a canary document, an AI-agent tripwire or an agent on a client network calls this manager at its public address. If the internet cannot reach that address, the token never fires and nobody notices. This page covers the two bundled ways to be reachable and the self-test that checks it.

## Choose an entry point

| | Caddy (`DF_PUBLIC_HOST`) | Cloudflare Tunnel (`DF_TUNNEL=1`) | Your own proxy |
|---|---|---|---|
| Open ports | 80 and 443 on this host | none | yours |
| Certificate | Let's Encrypt, automatic | Cloudflare's | yours |
| Who sees a hit | only you | Cloudflare relays every hit and can read it | depends |
| Source address of a hit | the caller's | the caller's (from Cloudflare's header) | the proxy's, unless you add it to **Trusted proxies** |

On a Compose install the bundled Caddy and tunnel are trusted already (`DF_TRUSTED_PROXIES` in `compose.yaml`). Addresses you add under **Trusted proxies** are added to those, and the setting shows the whole list **In effect**.

Both bundled entry points serve only what the internet needs: the token paths (`/c/`, `/d/`, `/k/`, `/l/`, `/m/`, `/a/`, `/t/`, `/w/`), agent sync (`/wire/`) and agent downloads (`/agent/download/`). Both lead to the `public` service, a process of its own that has no console, no API and no sign-in page. The console stays on the loopback port (`http://127.0.0.1:19720/app/`) unless you choose otherwise.

### Caddy

```bash
curl -fsSL https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/v0.2.5-hotfix/install.sh | DF_PUBLIC_HOST=df.example.com sh
```

Before you run it, point an A (or AAAA) record for the name at this host and open ports 80 and 443 to it: Let's Encrypt checks the name over port 80 before it issues the certificate. This path was run end to end against Pebble, Let's Encrypt's test server, with the real installer and Caddyfile ([verification](verification.md)). The installer:

- runs the `caddy` service (compose profile `public`) with `deploy/caddy/Caddyfile`;
- writes `public_url = "https://df.example.com"` and adds the name to `hosts` in `manager.toml` (so **Settings, Reachability** shows both locked; remove them from the file to edit them there);
- saves `DF_ENTRY=caddy` and `DF_PUBLIC_HOST` in `.env`.

Options: `DF_PUBLIC_CONSOLE=1` serves the console and sign-in pages too (`Caddyfile.console`) and turns on secure cookies; every account has a second factor, but decide this on purpose. `DF_HTTP_PUBLISH` and `DF_HTTPS_PUBLISH` change the host ports, for example behind a load balancer.

On an existing install, take `compose.yaml` and the `caddy/` folder from the release's `deploy/`, add `DF_ENTRY=caddy`, `DF_PUBLIC_HOST=...` and `public` to `COMPOSE_PROFILES` in `.env`, set the public address in **Settings, Reachability**, then run `docker compose up -d`.

### Cloudflare Tunnel

1. In the Cloudflare dashboard, create a tunnel (Zero Trust, Networks, Tunnels), and copy its token.
2. Add a public hostname to the tunnel, for example `df.example.com`, with the service `http://public:18720`: that serves the paths above and nothing else. (`http://manager:18720`, which this page named before 0.2.5-hotfix, publishes the console too. It still works; change it.)
3. Install with:

   ```bash
   curl -fsSL .../install.sh | DF_TUNNEL=1 DF_TUNNEL_TOKEN=... DF_PUBLIC_HOST=df.example.com sh
   ```

The token is saved in `.env`, which the installer then makes readable by its owner only. The `tunnel` service (compose profile `tunnel`) runs `cloudflared`; nothing listens on the host.

Every hit then passes through Cloudflare: the caller's address, headers and the token's path are visible to Cloudflare. For a client whose contract forbids that, use Caddy.

### Your own proxy

Set the public address in **Settings, Reachability** and forward the paths above to the manager. A hit is credited to the address that connected to the manager, which is your proxy's, unless you list the proxy's address under **Trusted proxies**: the manager then takes the right-most `X-Forwarded-For` address, the one your proxy appended. Anything to its left came from the caller and stays in the evidence only.

### The public paths without the console

`public` runs with Caddy or the tunnel. For a proxy of your own, add `apart` to `COMPOSE_PROFILES` and set `DF_PUBLIC_PUBLISH=127.0.0.1:19723` in `.env`, then point the proxy at that port: whatever it forwards, there is no console behind it. The manager itself (`127.0.0.1:19720`) goes on serving everything; without Compose, `manager --only public` and `manager --only console` are the two halves.

This keeps a flood or a flaw in the public paths away from the console's process. Both still use one database and one `manager.key`, so it is not a second line behind a process that was taken over.

### Only your own addresses

If you do publish the console, list who may open it under **Settings, Reachability, Console only from these addresses** (`networks` under `[console]` in `manager.toml`), for example `198.51.100.0/24`. The console, the API, feeds, MCP and the sign-in page answer everybody else with 404. Canary links and agents are not affected.

- It goes by the address the manager sees, or the one a [trusted proxy](#choose-an-entry-point) names. Behind a proxy that is not trusted, everyone has the proxy's address, and so has everyone who comes through the loopback port.
- It refuses a list without the address you are using. If you are locked out all the same, set `networks = []` under `[console]` in `manager.toml` and restart.
- A firewall that collects a [feed](feeds.md) needs its address in the list.

## One client that cannot reach it

The public address is the one every client's canary links use. Give a client whose network cannot reach it [an address of its own](canaries.md#settings). The self-test below checks the common address only, from the manager's host.

## The self-test

**Settings, Reachability, Run the self-test** (MSSP admins). The manager has no route to the internet, so the worker runs it over its own egress, from the manager's host, and the page shows each check:

| Check | Passes when | When it fails |
|---|---|---|
| Public address | one is set (the canary link base, else the public address) | set it on the same page |
| Name resolves | the name has a public address | create the DNS record; a private address is a warning: tokens fire only inside that network |
| Certificate | HTTPS with a valid certificate for more than 14 days | for Caddy, ports 80 and 443 must reach the host; plain HTTP is a warning |
| Token path answers | a token path fetched at the public address is answered by this manager | the port is closed or not forwarded, another server answers, or a proxy does not forward the token paths |
| DNS tokens | with a canary DNS zone, a public resolver (`1.1.1.1` unless set) gets an answer for a name in it | the zone is not delegated here, or UDP 53 does not reach the `canary-dns` service |

The fetch uses a signed nonce that only this manager can answer and that expires after five minutes; outside the test the path looks like any unknown token. The self-test never raises a finding.

**Hairpin NAT.** The token path is fetched from the manager's own host, not from somewhere else on the internet. On a home or office network, the host may be unable to reach its own public address through the router, although the internet can: the token-path check then fails here only. The other way round, a firewall rule or a local DNS answer can let the host reach itself where the internet cannot. A pass shows the public address leads to this manager; to know the internet gets through, try a URL token from a phone off Wi-Fi.

## API

`GET /api/v1/settings/reachability` and `POST /api/v1/settings/reachability/test`: see [API](api.md#settings).
