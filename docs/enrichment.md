# Source enrichment

An incident's source is no longer a bare address. Each address a decoy saw gets a **profile** from open data, looked up on your own host:

- **Where:** country and city, from DB-IP Lite.
- **Whose network:** the autonomous system number and organisation, from DB-IP Lite and IPtoASN.
- **What kind of network:**
  - *Tor exit*: on the Tor Project's exit list.
  - *Hosting or cloud*: the AS organisation is a hosting, cloud or data-centre provider.
  - *ISP or other*: anything else.
  - *Internal address*: RFC 1918, CGNAT, link-local or ULA.
- **Who else has seen it:** which open blocklists list it.
- **Whether it is routed at all:** IPtoASN says when no one announces the range.
- **Reverse DNS:** looked up through Tor and forward-confirmed (see below).

The profile shows on the incident page, in the incident list and in the [source view](sources.md). It is also in the API (`source_profile` on every incident) and in OCSF records as `src_endpoint.location` and `src_endpoint.autonomous_system`.

## Nothing leaves your host

Every lookup is local. The enrich worker downloads the databases and lists, and checks addresses against its own copy. **No source address is ever sent to a third party**, so an attacker watching a reputation service never learns that one of their addresses tripped a decoy.

That is also why there is no AbuseIPDB, GreyNoise or VirusTotal lookup for addresses. Each of those sends the address to someone else, and none of them is open data.

The one exception is reverse DNS. A PTR query is answered by the name server of whoever owns the address, which for an attacker's address is often the attacker. So it goes through Tor, the same way [payload fetching](payload-fetching.md) does. The attacker's name server sees a Tor exit, never you.
- Reverse DNS needs the Compose `fetch` profile; without it the name stays *pending*.
- It is never looked up for an internal address.
- With `[fetch] egress = "direct"` it is never looked up at all.
- **Settings, Enrichment, Reverse DNS** `off` (`[enrich] ptr = "off"`) turns it off.

A reverse name is chosen by the address's owner. It is shown as text, never as a link, and kept only if it is a valid host name. *Forward-confirmed* means the name resolves back to the same address.

## Internal addresses

Open data has nothing to say about `10.20.4.37`. An internal source is profiled as *Internal address* with no location or network.

## The data

| Source | What it adds | Refreshed | Terms |
|---|---|---|---|
| [DB-IP IP to City Lite](https://db-ip.com/db/lite.php) | country, region, city, coordinates | monthly | CC BY 4.0: the console shows "IP geolocation by DB-IP" with the data |
| [DB-IP IP to ASN Lite](https://db-ip.com/db/lite.php) | AS number and organisation | monthly | CC BY 4.0 |
| [IPtoASN](https://iptoasn.com/) | whether the range is routed; a second AS source | daily | Public domain (PDDL 1.0) |

Location accuracy is DB-IP's. A country is usually right; a city is a guess, and VPNs, Tor and cloud addresses locate the provider, not the person.

### Blocklist feeds

| Id | Feed | Category | Refreshed | Terms as published | Default |
|---|---|---|---|---|---|
| `feodo` | [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | botnet C2 | hourly | CC0 (abuse.ch terms of use, 3.4) | on |
| `tor-exit` | [Tor exit list](https://check.torproject.org/torbulkexitlist) | Tor exit | hourly | Published by the Tor Project for anyone | on |
| `blocklist-de` | [blocklist.de all](https://www.blocklist.de/en/export.html) | attacker | 6 h | "To be used at your own risk"; no licence stated | on |
| `cins` | [CINS Army](https://cinsscore.com/) | attacker | 6 h | "Parse and use in any way you see fit"; no licence stated | on |
| `et-compromised` | [ET Open compromised IPs](https://rules.emergingthreats.net/blockrules/) | attacker | daily, as ET asks | Proofpoint ET Open; no licence stated | on |
| `spamhaus-drop`, `spamhaus-drop-v6` | [Spamhaus DROP](https://www.spamhaus.org/drop/terms/) | hijacked network | 12 h | Free of charge, but no licence granted and use revocable | **off** |

The terms above are as read when each feed was added; they are the publishers' to change. Read them before relying on a feed in a commercial service. Name the feeds you want in **Settings, Enrichment, Blocklist feeds** or with `[enrich] feeds` (see [Configuration](configuration.md#source-enrichment)).
- Spamhaus is off because its terms grant no licence and forbid using its name in commercial materials. Turn it on only if your use fits them.
- A feed's own entries for private or reserved space are ignored, so a list that names `10.0.0.0/8` can't mark your own hosts.

A source that no feed lists is the normal case for a deception product: decoys catch the intruder already inside and the targeted attacker, who aren't on anyone's list yet. The [insights](insights.md) dashboard counts that share.

## How it runs

The `enrich-worker` Compose service runs by default:
- read-only, with no capabilities;
- on the database and egress networks;
- keeping its data in `enrich/` under your install directory.

Its loop:
- every 5 minutes, it downloads whatever is due;
- a download replaces the old file only once it parses, so a bad download never removes good data;
- every 10 seconds, it profiles up to 500 new addresses;
- when the data changes, it rebuilds older profiles and keeps their reverse DNS;
- once a day, it drops the profiles of addresses that retention has removed from every observation.

The manager itself has no internet access and needs none. It reads the profiles from the database, and the download state from the same place (`EnrichSource`), which `GET /api/v1/enrichment` shows to organization members.

It needs about 110 MB of memory while it loads the data. Without network access it keeps working from whatever it last downloaded; until the first download succeeds a profile says only whether an address is public or internal.

## When nothing is looked up

The dashboard's **Where they come from** and **What deception sees that blocklists don't** say so when the lookup has not run, and why:

| It says | What to do on the manager's host |
|---|---|
| Looking sources up is switched off | Turn on **Settings, Enrichment, Enrich sources**, then `docker compose restart enrich-worker` |
| The service is not running | `docker compose up -d enrich-worker`, then `docker compose logs --tail 40 enrich-worker` |
| The service runs, but never got its data | The line below it is what the download met with. With internet, allow the sites under [The data](#the-data); a failed download is tried again after an hour. Without, bring the data [by hand](#without-internet) |
| The data folder cannot be used | `sudo chown -R 10001:10001 ~/deceptionfield/enrich`, then restart the service |
| The sources are being looked up | Wait a minute or two |

Hits from before are looked up too. The error itself is shown to your own people, not in the client portal.

## Without internet

A manager without internet can be given the country data and the blocklists by hand. Every address is still looked up on the manager only.

1. On any machine with Docker and internet:

   ```sh
   mkdir enrich-data
   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/enrich-data:/out" \
     ghcr.io/ahmadjehad2000/deceptionfield:0.2.5-hotfix enrich fetch /out
   ```

   It downloads about 60 MB and lists what came. It needs no configuration and sends nothing of yours.
2. Copy the whole folder `enrich-data` to the manager's host, for example with `scp -r`.
3. There, in the install directory:

   ```sh
   chmod -R a+rX enrich-data
   docker compose run --rm -v "$PWD/enrich-data:/in:ro" enrich-worker --config /config/manager.toml enrich load /in
   ```

   Every file is read and its checksum compared first; a damaged or half-copied folder changes nothing. The running service notices within seconds and looks every source up again.

The country data changes monthly and the blocklists by the hour, so repeat it once a month at least. Old data stays in use until then.
