# Feeds: blocklists, MISP, Suricata and Prometheus

Deceptionfield shares what its decoys saw by **pull only**: a firewall, MISP, Suricata or Prometheus fetches a URL on the manager. Nothing is pushed anywhere, no outbound connection is opened for it, and nothing leaves until something with a token asks.

Every export is built from the same sources: network addresses of incidents at or above a severity, seen within a number of days, of clients that are not archived, and not resolved as benign, expected or a false positive. Whatever the settings, an export never lists:

- private, loopback, link-local, multicast, reserved or documentation addresses (RFC 5737, RFC 3849);
- the manager's own hosts and its trusted proxies;
- a client's **expected sources** (marked from an incident);
- anything in **Never list these addresses** (`feeds.never`, Settings → Threat intel), one address or network a line.

## Tokens

An MSSP admin issues a **feed token** in Settings → Threat intel → Feed tokens. It is shown once, and making one asks for your second factor when you gave it more than 15 minutes ago; a script cannot make one. A feed token reads the exports and nothing else: every other route answers 401, and the MCP endpoint refuses it. A personal token or a session of an MSSP admin or analyst reads the exports too, for a quick look.

Send it as `Authorization: Bearer dft_...`. A firewall that can only do HTTP Basic sends it as the **password**, with any user name; only a feed token is accepted that way.

Each answer carries `Cache-Control: no-store`. Revoke a token in the same place; the next pull is refused.

## Firewall blocklists

Define a list in Settings → Threat intel → Blocklists: a name (lower case, digits and dashes), the clients it draws on (all, or at least one named; an empty list is refused), the lowest severity, the days back and the most addresses (10,000 unless you say otherwise). **Edit** changes them; the name, and so the address firewalls read, stays. Each list is served in three forms:

| URL | Content |
|---|---|
| `/api/v1/feeds/blocklist/<name>.txt` | A `#` comment line, then one address a line, newest first. What firewalls read |
| `/api/v1/feeds/blocklist/<name>.csv` | `address,first_seen,last_seen,severity,incidents,clients,rules` (clients as a count) |
| `/api/v1/feeds/blocklist/<name>.json` | `{name, generated, addresses: [{address, first_seen, last_seen, severity, incidents, clients, rules}]}` |

**Seen by.** An agent in an intruder's hands can invent a hit from any address, and have a partner of yours blocked. With **Seen by: 2 agents**, an address is listed only when that many agents or sensors saw it. What the manager saw itself, such as a canary link that was opened, counts alone. The default is one agent, because most attackers touch only one. Your own addresses and those in [never list](#settings) are never listed either way. `feeds.misp_min_sensors` does the same for the MISP feed.

### Palo Alto Networks (PAN-OS)

Objects → External Dynamic Lists → Add: type **IP List**, source `https://<manager>/api/v1/feeds/blocklist/<name>.txt`, **Client Authentication** with any user name and the feed token as the password, and a certificate profile for the manager's certificate. Check for updates every hour or every five minutes. Use the list in a security policy rule as a source address, with action deny.

### Fortinet FortiGate

Security Fabric → External Connectors → Create New → **IP Address** threat feed: URI `https://<manager>/api/v1/feeds/blocklist/<name>.txt`, **HTTP basic authentication** on, any user name and the feed token as the password, refresh rate 5 to 60 minutes. Use the connector as a source address in a firewall policy that denies.

### pfSense (pfBlockerNG)

Firewall → pfBlockerNG → IP → IPv4 → Add: source `https://<manager>/api/v1/feeds/blocklist/<name>.txt`, format **Auto**, action **Deny Inbound**. pfBlockerNG cannot send a header or Basic credentials: fetch the list with a small cron job that sends the token (`curl -fsS -H "Authorization: Bearer $TOKEN" ... > /var/db/df.txt`) and point pfBlockerNG at the local file, or put an authenticating proxy in front of the manager that only it may reach.

### Anything else

```sh
curl -fsS -H "Authorization: Bearer $DF_FEED_TOKEN" https://manager.example.com/api/v1/feeds/blocklist/edge.txt
```

## MISP

The manager serves a MISP **feed** (MISP format): `manifest.json`, `hashes.csv` and one `<uuid>.json` event per incident. In MISP: Sync Actions → Feeds → Add Feed: provider `Deceptionfield`, input source **Network**, URL `https://<manager>/api/v1/feeds/misp`, source format **MISP Feed**, and in **Headers** `Authorization: Bearer dft_...`. Enable it and fetch.

Each event is one incident: its source address (`ip-src`, to IDS), the user agent, URLs and payload SHA-256 its observations carried, a TLP tag (`feeds.misp_tlp`, TLP:AMBER by default) and an ATT&CK galaxy tag per technique its findings map to. Events never name a client, a site, a sensor or a decoy. A uuid is stable for the same incident on the same manager, so MISP updates the event rather than adding another. Which incidents are shared is set by `feeds.misp_min_severity` and `feeds.misp_days`.

`hashes.csv` follows the MISP feed layout as we understand it (the MD5 of each value and its event uuid); it is tested against our own reader, not yet against a MISP instance.

## Suricata and Snort

`/api/v1/feeds/suricata.rules` answers a rules file:

- **Reputation rules**: `alert ip [<addresses>] any -> $HOME_NET any`, 200 addresses to a rule, for the addresses `feeds.suricata_min_severity` and `feeds.suricata_days` select.
- **Content rules**: one per attack the decoys saw in that time, on any port, since a service is often moved: Redis `SLAVEOF`/`REPLICAOF`, `MODULE LOAD` and `CONFIG SET dir`/`dbfilename` (anchored to Redis's own request framing), Docker API container create (and with host access), Elasticsearch scripts calling `Runtime` or `exec`, PostgreSQL `COPY ... PROGRAM`, MySQL `INTO OUTFILE`/`LOAD_FILE`, and Android debug bridge shell downloads. Other attacks the decoys record have no content rule yet; their addresses are in the reputation rules.

Sids start at `feeds.suricata_sid` (1910000 by default, inside the local range 1000000 to 1999999): reputation rules at +0, content rules at +1000. `rev` is the day the file was made. With suricata-update:

```sh
suricata-update add-source deceptionfield https://manager.example.com/api/v1/feeds/suricata.rules \
  --http-header "Authorization: Bearer $DF_FEED_TOKEN"
suricata-update && suricatasc -c reload-rules
```

The file loads in `suricata -T` (7.0), and every content rule has been run over traffic from the real tool: redis-cli, the docker CLI, curl, psql, the MySQL client and adb, captured attacking the decoys. Each rule fires on its attack, and none fires on another protocol's (`tests/test_suricata_traffic.py`, run in CI).

## Prometheus and Grafana

`/api/v1/feeds/metrics` is Prometheus text: counts and ages, never names of clients or addresses.

| Metric | Labels | Meaning |
|---|---|---|
| `deceptionfield_observations_last_day` | | Observations stored in the last 24 hours |
| `deceptionfield_findings_last_day` | `severity` | Findings raised in the last 24 hours |
| `deceptionfield_incidents` | `state`, `severity` | Incidents by state |
| `deceptionfield_deliveries` | `state` | Deliveries by state |
| `deceptionfield_sensors` | `seen` (`recent`, `stale`) | Sensors that reported in the last 10 minutes, and the rest (retired ones included) |
| `deceptionfield_heartbeat_age_seconds` | `service` | Seconds since each worker last beat |
| `deceptionfield_delivery_queue` | | Deliveries due and waiting |
| `deceptionfield_delivery_lag_seconds` | | How long the oldest delivery due now has waited |
| `deceptionfield_delivery_oldest_pending_seconds` | | Age of the oldest waiting delivery, delayed ones included, from when what it carries happened: alert on this for notices that keep failing |

```yaml
scrape_configs:
  - job_name: deceptionfield
    scheme: https
    metrics_path: /api/v1/feeds/metrics
    authorization: {type: Bearer, credentials_file: /etc/prometheus/df-feed-token}
    static_configs: [{targets: ["manager.example.com"]}]
```

`deploy/grafana/deceptionfield.json` is a Grafana dashboard of these metrics: import it (Dashboards → New → Import) and choose the Prometheus data source.

## Settings

All in Settings → Threat intel; a value set in `manager.toml` is shown locked.

| Setting | Default | |
|---|---|---|
| `feeds.never` | empty | Addresses and networks never listed |
| `feeds.misp_min_severity`, `feeds.misp_days` | high, 30 | Which incidents the MISP feed shares |
| `feeds.misp_min_sensors` | 1 | How many agents have to have seen an address before the MISP feed shares it |
| `feeds.misp_tlp` | tlp:amber | Its TLP tag |
| `feeds.suricata_min_severity`, `feeds.suricata_days` | high, 30 | Which addresses get reputation rules |
| `feeds.suricata_sid` | 1910000 | The first sid |
