# Sources

**Sources** (`/app/sources`) lists every address the decoys saw. Opening one shows everything that address touched.

For an MSSP this is the cross-client view. Most attackers don't hit one client and stop. The same scanner, password sprayer or intruder's VPS shows up at several clients, and seeing that tells you it is a campaign, not a stray hit.

## Who sees what

Everything is scoped by the sites you may see, exactly like incidents:
- An **MSSP admin or analyst** sees every client: an address's row counts all of them, and its page names each client it reached.
- A **client user** (including the read-only portal) sees only their own client. Counts, charts, related sources and incidents are all computed from that client's rows alone, so nothing of another client is ever counted, named or hinted at.
- An address that none of your sites saw is *not found*, even if another client's decoys saw it.

## The list

The list is ordered by incidents, then hits, within a range (24 hours, 7, 30 or 90 days). Each row shows:
- the address, with its [enrichment](enrichment.md): country, network, Tor or hosting, and the blocklists that list it;
- its incidents, the highest severity among them, and its hits;
- for an MSSP, how many clients it reached;
- an activity sparkline across the range;
- when it was last seen.

You can filter by client, kind of network (Tor exit, hosting or cloud, ISP or other, internal), whether a blocklist lists it, country, and address prefix (`10.20.` finds a subnet). The filters are kept in the page address, so a filtered view can be bookmarked or shared with a colleague, and they will see it within their own access.

*On none* in the Blocklists filter lists sources no blocklist knows. That is the normal case for what a deception product catches: someone already inside, or a targeted attacker. It is the list to read first.

## One source

- **What it is**:
  - location, network, kind of network;
  - reverse DNS (looked up through Tor, see [enrichment](enrichment.md)) and the blocklists that list it;
  - first and last seen.
- **Figures**: clients reached, incidents, hits, decoys touched, and how many different passwords it tried. All of its hits are counted, however many they are. Passwords are counted by their keyed digest, and neither a password nor a digest is shown.
- **Activity**: hits over the range, stacked per client, with a heatmap of clients by day for an MSSP. Each chart has a **Table** button that shows the same numbers as a table.
- **Clients**: each client it reached, with incidents, highest severity, hits, and first and last seen.
- **ATT&CK techniques** from its findings, each linking to MITRE ATT&CK, and the rules that raised them.
- **User names tried**, by sign-in method, and the **tools** its client fingerprints name (impacket, NetExec, Hydra and others).
- **Payloads** it served to the [fetch worker](payload-fetching.md).
- **Related sources**: other addresses seen at your sites that share something with this one:
  - *Same password*: they tried a password with the same keyed digest, as in a spray or a shared credential list.
  - *Same tool*: the same client fingerprint.
  - *Same network*: the same /24 (/48 for IPv6).
  - *Same AS*: the same autonomous system.
- **Incidents** from it, newest first.

Every source address on the incident pages and in the incident list links here.

## API

`GET /api/v1/sources` and `GET /api/v1/sources/{ip}`: see [the API reference](api.md).
