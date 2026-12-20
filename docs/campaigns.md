# Campaigns

**Campaigns** (MSSP admins and analysts) groups network sources across every client by what they shared: one actor rotating addresses, or one botnet working through many clients, shows as one row.

Two sources are linked when, in the window, they:

- spoke with the **same client tool**: its fingerprint, such as an SSH client's HASSH or a protocol client's handshake (the tool's name shows when it is known); or
- tried the **same password**: compared by its keyed digest. The password itself is never compared, stored for this or shown.

Linked sources form a campaign however long the chain: if A and B used one tool, and B and C one password, A, B and C are one campaign. Each shows its shared indicators, its busiest sources (each links to the source's page), its clients, its hits, when it was first and last seen, and the highest severity of its sources' incidents. The id is stable while the indicators are the same.

An indicator shared by very many sources says nothing about who is behind them: the password `123456`, a scanner library everyone uses. One seen from more than **Common indicator above** sources links nothing and is listed under the table as too common.

Sources of archived clients, and observations a detection rule made, are left out.

## Settings

Settings → Threat intel:

| Setting | Default | |
|---|---|---|
| `campaigns.days` | 30 | The window; the page can also ask for 7, 30 or 90 days |
| `campaigns.min_sources` | 2 | The fewest sources a campaign has |
| `campaigns.max_sources` | 500 | An indicator shared by more sources than this is common and links nothing |

The API is `GET /api/v1/campaigns?days=30` ([API](api.md#campaigns)).
