# Insights

The console's landing page (`/app/`) opens with **Insights**: what the decoys saw over a range, across the clients you may see. Each client's monitoring page carries the same view for that client alone, and so does the portal. Under the insights, the ranked table of [clients needing attention](monitoring.md#overview-ranking) stays as it was.

Pick a range (24 hours, 7, 30 or 90 days) and, for an MSSP, one client or all of them. Every figure is computed from the same slice, so the numbers always agree with each other.

## Headline figures

| Figure | What it counts |
|---|---|
| Incidents opened | Incidents opened in the range |
| High or critical | Of those, the high and critical ones |
| Unresolved now | Incidents not resolved, whenever they opened |
| Hits on decoys | Observations: every request, connection, file open and token use |
| Sources | Different source addresses |
| Clients with an incident | MSSP, all clients: clients with an incident opened in the range |
| Mean time to acknowledge | From an incident opening to its acknowledgement, over the incidents opened in the range |
| Mean time to resolve | From opening to resolution, the same way |

Each figure shows how it moved against the range before (the 7 days before the last 7 days, and so on). The change is written out ("Up 3 on the 7 days before") with an arrow; colour only adds emphasis. A rise in incidents or in response times is marked worse. Hits and sources are not marked either way: more hits can mean more attackers, or more decoys.

## The charts

Every chart has a **Table** button with the same numbers as a table, and every mark shows its value on hover.

- **What the decoys raised**: findings over time, stacked by severity, per hour (24 hours, 7 days) or per day (30, 90 days). The table adds hits and incidents opened per bucket.
- **ATT&CK techniques reached**: each technique the findings map to, under its tactics in kill-chain order, shaded by how many findings reached it (lighter is more). Each cell opens the technique's MITRE ATT&CK page. Names and tactics come from MITRE ATT&CK Enterprise 20.1, bundled with the manager.
- **How far they got**: incidents that reached each stage of the kill chain: reconnaissance and discovery; initial access and execution; credential access; lateral movement; collection and exfiltration; impact. An incident counts at each stage any of its findings' techniques belongs to.
- **What deception sees that blocklists don't**: the share of public sources that no open blocklist lists (see [enrichment](enrichment.md)), and how many sources are new in the range against seen before. A high share is the point of deception: these are the ones nothing else would have flagged.
- **Who is knocking**: the busiest sources, with their enrichment and a sparkline, each linking to its [source page](sources.md).
- **Where they come from**: hits by country on a world map, and the top five countries. Internal sources have no country. The map is Natural Earth's (public domain) and is loaded only when shown.
- **When they act**: hits by weekday and hour, in UTC.
- **User names tried**, **Decoys hit most** and **Rules raised**.

## Across clients

For organization members viewing all clients, **Across clients** lists what reached two or more clients in the range:
- **Sources at several clients**: one address, many clients, which is a campaign.
- **Passwords sprayed at several clients**: passwords matched by their keyed digest. Each is shown only as "Password 1", "Password 2", with the user names tried with it and how many clients and sources used it. Neither the password nor its digest is ever shown, and a client user never sees this section.

## Monthly reports

The client [report](reports.md) PDF carries the month's own version: hits per day as a chart, and the busiest sources with their country, network and whether a blocklist lists them.

## API

`GET /api/v1/insights?range=&client=` returns every figure above (see [the API reference](api.md)). It is cached for a minute per reader scope, range and client.

## Colours

The charts use palettes checked against the console's dark surface for contrast and colour-blind separation:
- severity is one red-orange hue stepping lighter as it rises;
- counts on maps and grids are one blue stepping lighter as they grow;
- series (clients on a source page) take a fixed order of eight colours, and a ninth folds into "Other".
