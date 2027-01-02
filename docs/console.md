# Console

The console is the web interface for setting up deceptionfield, adding clients, seeing which client needs attention and how much of each client's surface is protected, and giving a client's own people a read-only portal. It is a React single-page app that the manager serves at `/app/`. Sign-in stays on the manager's own Django page at `/login/`.

## Open it

- First run: open `/app/setup`. The installer prints this address with a setup code. See [first-run setup](configuration.md#first-run-setup).
- After setup: open `/app/`. Signing in at `/login/` on its own lands on the console at `/app/`. If you are not signed in, you are sent to `/login/` and returned to the console after signing in. Until setup is complete, signed-in MSSP administrators are redirected to `/app/setup`; anyone else uses the console under a notice that an MSSP administrator still has to finish setup.
- The manager's older server-rendered pages are gone: everything is in the console. Their addresses (`/overview/`, `/deployments/...`, `/fleet/...`, `/observations/...` and the rest) redirect permanently to the matching console page under [Operations](#operations), keeping the query string.

## Setup wizard

Shown once, at `/app/setup`. Four steps:

1. **Administrator**: enter the setup code, a username and a password (12 to 128 characters), choose how you will use it (one organization or an MSSP with several clients; single mode changes the wording, for example Set up protection instead of Add client), then scan the QR code with an authenticator app and enter its code. This creates the first organization administrator with that app as its [second factor](sign-in.md), sets the mode, shows ten recovery codes once and signs you in. The mode can be changed later; single sign-on is set in Settings, Sign-in.
2. **Brand**: display name, primary and accent colours as `#rrggbb`, and an optional PNG logo.
3. **Alerts**: a Slack or Microsoft Teams channel by its incoming webhook URL, or nowhere yet. The step stores the URL encrypted in a destination profile (`alerts-slack` or `alerts-teams`) and makes an organization [destination](#destinations-and-routing) with it, which every client's incidents reach. Email, a SIEM, paging and PSA tickets are set up under Settings and Destinations; **Something else** links to both. A channel an earlier version stored, which was never delivered to, is cleared once the destination exists.
4. **Finish**: completes setup, then goes to the first client wizard or to the dashboard.

If an administrator already exists but setup is unfinished, the wizard asks you to sign in and continues from the first step the server has not stored yet: brand or alerts.

## Finding your way

The menu has three groups: what to watch (Clients, Incidents, Sources, Campaigns), what decides (Detections, Playbooks) and what runs it (Operations, Destinations, Usage, Settings). It marks where you are, inside a client too, and the line above a page's title leads back. On every page but the dashboard, colour means one thing: a frame is a severity, green works, amber needs a look, rose failed, blue opens something, and orange is the next thing to do. Beside the name of the console stands the version you run, for your own staff and not in the client portal. When a newer release is out, administrators see its number there; it leads to [the upgrade steps](backups.md#updates).

## Onboarding wizard

Adds a client at `/app/clients/new` (organization administrators only) and can be resumed at `/app/clients/SLUG/onboard`. The server decides the true step when you reopen it. Three steps:

1. **Client**: name, industry, size and, optionally, what they use. The industry chooses the decoys to start with. The identifier (fixed once created) is made from the name and shown as a line, with **Change identifier**. **Decoy replies** says whether decoys may answer with the self-hosted model (allowed unless you turn it off; see [Decoy replies](llm-replies.md)).
2. **Install**: the screen lists the decoys the machine will get, then asks how to install. **Review the decoys** opens them to edit; the suggested ones are saved as the client's plan when you install with them. **Agent** (the default) gives an install command per OS (Linux, Windows, macOS tabs) with a one-time enrolment token; see [Install from the console](agent.md#install-from-the-console). **Your RMM** gives a script for one RMM and OS with a fleet token; see [Deploy with your RMM](rmm.md). **Docker sensor** gives a key and a command. The site (`hq` unless you change it), what the agent starts with and its group are one line, with **Change**. The same screen then watches: it says when the machine connects, shows the address to open (the agent's own address, port 18721 and the first restricted page) and says when that request has arrived and whether it raised a finding. It checks every 3 seconds, and after a minute without a connection it says what to look at. An agent that starts with nothing has only to connect. **Install later** and **Finish later** leave it for another day.
3. **Ready**: how far it is proven (tested, connected, or nothing installed yet), what is worth doing next, and links to the client, to add another and to invite someone from it.

The decoys (`/app/clients/SLUG/onboard?step=plan`, or **Edit the plan** on the client's Decoys tab) are one line each: tick to include, open to change the title, text or file name. They are grouped as pages and files. **Add a decoy file** adds one placed on hosts running the agent: a file name, a location (Public Documents or the shared folder) and the text, up to 20 decoys in all. Saving installs nothing and changes no agent; see [Endpoint mode](agent.md#endpoint-mode-decoy-files).

**Apply to agents**, beside **Edit the plan**, takes a changed plan over to machines that already run. It lists every agent and Docker sensor with what the plan would do there: decoys that are new, those that change (each difference as it is now and as it would be, also where somebody changed it on the agent itself), those taken away because they are no longer in the plan, and what cannot be applied and why. What was put on one agent alone (its own decoys, listeners, ports, servers and exceptions) is listed as kept and is not touched. Nothing changes until you tick agents and press **Apply**; an agent that changed after you looked is left out and said so. Client admins and MSSP admins can do it, and each agent is an audit entry (`client.plan.apply`).

The client's Overview shows **Continue setup** while the client has no live sensor (an enrolled agent counts as one), to organization administrators and to client admins of that client. Beside its incidents, **Finish setting up** lists what the client still lacks, each linked to the page that finishes it: a saved plan, a sensor or agent that reported, a planted canary token, alerts that reach someone, and a passed [reachability self-test](reachability.md#the-self-test). It disappears once all are done. Its Agents tab lists the sensors: the Sensors list shows Docker sensors; agents are listed in their own Agents table with version, OS, mode and capabilities. Revoking an agent also retires it, so it drops out of the live Agents table. Its enrolment token table shows each token's kind (single or fleet), uses (`3 / 100`) and state (unused, used, active, exhausted, expired or revoked). Client admins can revoke an agent, or an unused or active enrolment token, there; both ask for confirmation.

## Dashboard

`/app/` opens with [Insights](insights.md): headline figures against the range before, findings over time by severity, the ATT&CK techniques and kill-chain stages reached, the busiest sources, a world map, hours of the week, and (for an MSSP) what reached several clients. Under them is the ranked client overview: a table of the clients you can see, the one that most needs attention first. See [Monitoring](monitoring.md#overview-ranking) for the order; the server decides it and the console does not re-sort.

- **Search and filters**: above the table, search by name, keep the clients whose worst open severity is at least medium, high or critical, or only those with something to look at (an open incident, or a sensor, decoy or delivery issue). The order stays the server's.
- **Columns**: client (a link to its page), worst open severity, open incidents, coverage (a percent, or No plan yet), and the sensor, decoy and delivery issues in words (for example `2 silent, 1 stale`, or None).
- **Single mode**: the page is headed Protected environment and shows the one environment's name, its open incidents and its monitoring view directly. Once the one allowed environment exists, Set up protection is replaced by a note to switch to MSSP mode.
- **Organization administrators** get an Add client button and a Show archived clients toggle. The archived list is a plain list, not the ranked table; archived clients can be restored from it and have no detail page.
- **A client** opens as one place with tabs: **Overview** (its five most severe unresolved incidents, expected sources, what is left to set up, the [coverage score](monitoring.md#coverage-score) and how many of its agents and sensors are healthy), **Incidents**, **Monitoring**, **Agents** (agents, enrolment tokens, Docker sensors, and **What decoys capture**: each sensor's [capture level](research.md), which an MSSP admin switches), **Decoys** (the decoy plan, [breadcrumbs](breadcrumbs.md), [canary tokens](canaries.md) and cloud connectors), **Destinations** (its own destinations and routing) and **Settings** ([reports](#reports), members and invitations, decoy identity, AI, archive). Who may change what is as before: a tab shows what your role can see. Earlier links to a section (`#reports`, `#canary-tokens`) open its tab.

## Monitoring page

`/app/clients/SLUG/monitoring` (the client's Monitoring tab) shows one client's health in four tables: coverage by surface, sensors, decoys and delivery. Every state is shown in words; rows that need attention are marked. The page is read-only. See [Monitoring](monitoring.md) for each state and what decides it.

## Reports

The Reports section of the client's Settings tab lists the client's [monthly reports](reports.md), newest month first: month, state (Queued, Rendering, Ready or Failed, with the reason for a failure), who requested it (Scheduled for the worker's own) and when it was rendered.

- **Download** appears on a ready report, for everyone who can see the client.
- **Request report**, with a choice of the last 12 finished months, **Retry** on a failed report and **Regenerate** on a ready one appear for an MSSP admin and for the client's admin. Regenerate removes the current PDF until the new one is ready. A refusal from the server (for example a month before the client was added) is shown as its message.
- While a report is queued or rendering, the list refreshes every 5 seconds.
- **Email** lists who gets each scheduled report as a PDF; admins edit it, one address per line ([Email](reports.md#email)). A row shows when its report was emailed.

The client's **Agents** section has **Update agents automatically**: on by default, an admin can pause it for this client ([Automatic updates](agent.md#automatic-updates)). An agent's **Status** tab ends with its [health history](monitoring.md#health-history): a strip per decoy over 7 days and the changes, with the health notices that went out.

## Usage

`/app/usage` (Usage in the header) shows the [usage export](usage-metering.md) as a table: client, month, events, peak sensors, peak decoys and peak tokens, for a range of months chosen from the last 24. It opens on the last three finished months. Download CSV fetches the same range as a file. A month that is not yet complete is marked Provisional: its figures can still rise.

The header link is shown to MSSP roles and to client admins; the server decides which clients' rows each gets. A portal user has no Usage page.

## Portal

A user whose every grant is the client viewer role gets the read-only portal in place of the staff console. See [The portal](monitoring.md#the-portal).

- **Landing**: with one client, `/app/` goes straight to that client's monitoring page. With several, it shows the ranked overview of their clients, each linking to its monitoring page, and the monitoring page gains an All clients link.
- **Header**: Monitoring, Incidents and Sources only.
- **Incidents**: the lists and incident pages, without Acknowledge and Resolve.
- **Sources**: the [source view](sources.md) of their own client only.
- **Reports**: the monitoring page ends with the client's report list, with Download on ready reports and no other control.
- **Not available**: the client page opens the monitoring page instead; onboarding and the destination pages return to the landing page. No add, edit, archive or invite control is shown.
- **Branding**: the organization's name, colours and logo apply as for staff.

The console only hides controls. What keeps a portal user read-only is the API, which refuses every write from a client viewer.

## Incidents

Findings are grouped into incidents: one client, one site, one source (a network address, or a host and its local user), close in time. See [Rules and incidents](architecture.md#rules-and-incidents).

- **Lists.** Incidents in the header goes to `/app/incidents`, every client you can see (an MSSP role sees all clients, with a Client column). A client's list is at `/app/clients/SLUG/incidents`. Each row shows `INC-n`, severity, state, site, source, the number of findings and when it was last seen, most severe first, then most recent. The state filter starts at open and acknowledged; the others (severity, assigned, who is [behind it](ai-attackers.md), and on the list of every client the client) start at any, and **Order** can put the latest activity first instead. The filters stand in the address, so a filtered list can be bookmarked or sent on, and going back from an incident brings the list back as you left it, at the same place, with what you did shown in the row. Load more fetches the next page. Each minute the list looks for changes: the rows shown are brought up to date where they stand, and what is new is only counted (**3 new**) until you press **Show them**.
- **Several at once.** Analysts and operators tick incidents, or press **Resolve all that match**, which counts what the filters match before anything happens. One reason and one optional note go on each; each is resolved on its own, with its own audit entries, and only where your role on its site allows it. One that gained a finding since you looked stays open, and is listed with why. What goes out is in [Notifications](notifications.md#delivery-order-and-retries).
- **Sources** (`/app/sources`): every address the decoys saw, the busiest first, with its enrichment, incidents, hits, clients reached (MSSP) and activity; filters by range, client, kind of network, blocklists, country and address prefix. Each opens the [source page](sources.md): everything that address touched at the clients you may see, with charts and their table views, techniques, user names, tools, payloads and related sources. Source addresses on incident pages link here.
- **Detections** (`/app/detections`, organization members): the [custom detections](detections.md) with their state, severity, techniques, where each is edited (console or files) and how many findings it raised, and the built-in rules as YAML for reference. A detection opens in an editor with line numbers: **Check** marks the line of the first problem, **Run backtest** shows what it would have raised over the last 7, 30 or 90 days without storing anything, and the MSSP admin saves a new version, turns it on or off, or deletes it. A detection the worker turned off (its regular expression ran out of time) says why. The field reference sits beside the editor.
- **Playbooks** (`/app/playbooks`, organization members): the [playbook packs](playbook-packs.md) by use case, each with its summary, steps and actions, and where it is on: Off, On or Dry run for all clients, and per client where a client differs, with the destinations its notify and webhook actions use. The MSSP admin changes them; analysts read. On an incident page, a **Playbook** panel shows the checklist of each pack that applies (tick a step if you act on the incident; who ticked it and when is shown), the incident's tags, and what each action did: done, would do (dry run), skipped, over the hourly limit or failed, with why.
- **Agent page** (`/app/clients/SLUG/agents/NAME`, from the agents list on a client's page): opens on **Status**: its problems (failing first), when it last reported, its OS, version, uptime, memory, free space, clock against the manager's, events waiting or lost, its addresses, each decoy it serves with its state and when it was last reached, and packet capture. Status refreshes every 15 seconds. **Settings** holds its capture level and packet capture (on or off, and its windows and limits; MSSP admin); **Setup** gives the packet capture setup script for its OS, or any other, to download. See [Agent health](agent.md#health-and-status). The agents list shows a problem count beside each agent's state. A source page whose address an agent reports as its own names that agent.
- **Incident page** (`/app/incidents/ID`): severity, state, client and site, source (with its [enrichment](enrichment.md): country, city, network, Tor or hosting, the blocklists that list it, and its reverse DNS name), opened, last seen, and how many times it reopened; its ATT&CK techniques, each linking to the MITRE ATT&CK page; the timeline of its findings (oldest first, 200 at a time: **Load more findings** brings the next) with each finding's severity, state and time and what saw it (a sensor, or a canary token by its kind and label); and its moves (who, when, what, why).
- **Evidence.** Each finding in the timeline has an Evidence button that opens what the finding was raised on, in place: the time with its time zone, the decoy or token, what was done to it, the source address and what that address does and does not establish, and the finding's ATT&CK techniques. A decoy file shows the local user and process; a cloud or identity tripwire shows the provider's log event; an AI-agent tripwire shows the tool called and its arguments. A link ending in `#finding-ID` (the hits on a client's page link this way) opens that finding's evidence and scrolls to it. Viewers see a token's kind but not its label. A sign-in whose password a research sensor captured says it is held encrypted; an MSSP admin gets **Reveal password**, which shows it until Hide and records each reveal in the audit log. A finding whose agent captured its packets says so, with the packet count and backend; an MSSP admin gets **Download pcapng** and **Show transcript** (the attacker's and the decoy's bytes as hex and text, in order), each recorded in the audit log. See [Packet capture](packet-capture.md). **Download handoff packet**, under the evidence, saves the same evidence with the finding's review history as one JSON file (`INC-n-finding-ID-handoff.json`) to hand to another team or attach to a ticket.
- **Acting.** Analysts and operators of the incident's site (MSSP analysts and admins, client admins, site analysts and operators) see Acknowledge (on an open incident), Resolve (on an open or acknowledged one) and Reopen (on a resolved one). Resolve asks for a reason: Benign, Expected, Contained, False positive or Duplicate. Each move takes the incident's findings with it. If the server refuses a move, its message is shown and a chosen resolve reason is kept. A resolved incident also reopens by itself when a later finding from the same source arrives within 24 hours. Viewers and engineers read only, unless one of their roles on the site is analyst or operator.

- **Assignment.** Analysts and operators give an incident to anyone who can act on its site, or take it themselves (**Take it**). The assignee shows on the incident and in a column of the lists, which filter by **Assigned**: to me, to nobody or anyone. Every change is audited and listed in the notes.
- **Notes.** The incident page lists its notes: what analysts wrote, the notes playbook packs add, assignments and sources marked as expected, oldest first. Analysts and operators add a note (up to 4000 characters); every reader of the incident sees them, and so does the handoff packet.
- **Mark source as expected.** For a network source, an analyst marks the address as expected on the incident's site (or, as a client admin or an MSSP role, on every site of the client) for 24 hours, 7 days, 30 days or until withdrawn, with a reason. The incident is resolved as Expected, and until the mark ends that address raises no finding there: its observations are kept with the mark as their exception, as a deployment's automation exception does. It holds for a visit to a canary link too. **A planted password still alerts, whoever uses it**: a scanner that signs in with one has been taken over. A DNS resolver cannot be marked, since many people share it, nor can a log entry without an address. A source that reached the decoys only through a proxy cannot be marked, since its address is the proxy's. The client page lists the marks under **Expected sources**; who could make one withdraws it.
- **Who is behind it.** Where somebody used what they read in a decoy, or came under a name known from an AI attack tool, the incident page says whether an [AI agent](ai-attackers.md) is likely behind it, with every sign and when it was seen. The lists mark such an incident, and **Behind it** keeps only those.
- **When somebody gets into a decoy** (the client's Settings tab): whether what lies in its decoys [leads from one to the next](trails.md), where it leads at the moment, and whether its web decoys [go on without an end](ai-attackers.md#the-intranet-without-an-end). An admin of the organization or the client switches them.
- **ATT&CK names.** Technique chips show the name beside the id, for example `T1021.002 SMB/Windows Admin Shares`, from the bundled ATT&CK data.

## Your settings

`/app/account`, from your username in the header, is each person's own:

- **Preferences**: your time zone (the browser's unless you choose one) and clock for every time and chart in the console, whether recent times read *3 h ago* or as a date, and the page that opens when you sign in. A link you were sent still opens what it links to. Records, reports and exports stay in UTC, and evidence names its zone.
- **Security**: your password, second factors and recovery codes. See [Signing in](sign-in.md).
- **API tokens**: make one with an end date (it is shown once), see when each was last used, and revoke it. Making one asks for your second factor when you gave it more than 15 minutes ago.
- **Devices**: where you are signed in, with the browser, address and last use (to about ten minutes); sign out one or all the others. A sign-in from before 0.2.4 shows as *Unknown device*. *Password given, no second factor* means that somebody has your password: change it.
- **Branding** (MSSP admins): the organization's name, colours and logo, as the setup wizard asked for them.

## Settings

`/app/settings` (MSSP admins) edits every value the manager reads while it runs, by page, in a menu beside them: Organization, Reachability (with the [self-test](reachability.md#the-self-test)), Sign-in, Capture and research, Payload fetching, Enrichment, AI, Cloud connectors, Destinations, Threat intel, Reports, Agents, and Health and backups ([install health, backups and diagnostics](backups.md)). Each value says whether it comes from `manager.toml` (locked), was set here, or is the default; **Reset** returns it to the default. Secrets are write-only. A provider, connector, profile or feed is added from a form built from its type. See [Settings in the console](configuration.md#settings-in-the-console).

## Destinations and routing

Incident notices (chat, email, paging, webhook, SIEM, PSA tickets) go to destinations. See [Notifications](notifications.md) for what each one sends.

- **Organization destinations** (`/app/destinations`, Destinations in the header for anyone with an organization role): they receive every client's incidents. Organization administrators edit them; MSSP analysts read.
- **Client destinations** (`/app/clients/SLUG/destinations`, the client's Destinations tab): that client's own. Its client admins and organization administrators edit them; MSSP analysts read; client viewers have no access. The page lists the client's own destinations only, not the organization's.
- **Add a destination** asks for a name (fixed afterwards, as is the type), a profile, and the options for the profile's type: the minimum severity, which incident events to send, at organization scope an optional list of client slugs, and the type's own fields (recipients for email, board and statuses for a PSA and so on). Profiles come from **Settings, Destinations** or `manager.toml`; if none is listed, an MSSP admin has to [approve one](configuration.md#destination-profiles) there. Edit changes the options or switches to another profile of the same type; clearing Enabled stops new notices.
- **Send test** asks the worker to try the destination and shows its answer. The page waits about 30 seconds; after that it says the test is queued, and the result appears in the Last test column on reload. For PagerDuty and Opsgenie the row warns that a test creates a real alert, resolved straight after.
- **Delivery log** (`/app/destinations/ID`, from a destination's name): each notice with its incident, event, state, attempts, reason, due time and replays, newest first, with a state filter and Load more. Replay queues a rejected delivery again.
- **Routing** (on the client's page, below its destinations): for each destination type, whether the client's incidents reach Organization and client destinations (the default), Client destinations only, or none. Only organization administrators change it.

Site destinations, which carry observation records, are under [Operations](#operations), Site destinations.

## Operations

`/app/ops`, **Operations** in the header for anyone with a role on a site (MSSP admins and client admins are operators of their sites; MSSP analysts are analysts). It is the sensor-level work, scoped to the sites you hold a role on; a portal user does not see it. People with only site roles land here after signing in.

- **Overview**: active sensors, those without a current report, failing binds, event losses and receipt faults, delayed or rejected deliveries, the latest trip tests and configuration changes. A site filter appears when you have more than one.
- **Fleet** (`/app/ops/fleet`): each sensor with its listeners as reported and, per destination, records waiting and rejected. A destination opens its delivery page: recovery timing since a time you choose, the last 15 one-minute samples, and each record with **Send again** for a rejected one (operators). Operators also enrol a Docker sensor here and see its bootstrap key once; agents are enrolled from the client page.
- **Deployments** (`/app/ops/deployments/NAME`): the manifest as YAML. Operators edit it, **Preview the change** (the diff) and then **Apply this change**, which uses the preview's ticket and is refused if the deployment changed in between; **Reset**, **Retire** and **Roll back** to an earlier revision ask for confirmation. An engineer may change placements and exceptions only. **Run** compares scenarios (YAML, `schema_version: 1`) or tests exceptions against the draft without applying it. The page also lists each listener as requested and as reported, and the latest changes. Viewers and analysts read the manifest.
- **Trip tests** (from a deployment): an operator picks a restricted placement and a destination and gets a path to fetch from the client network within ten minutes; the trace page follows it from listener to observation, finding and delivery, and for Elasticsearch can search for the event.
- **Runtime settings** (from a deployment): sync interval, batch limits, recovery slots and the preferred collector, with the values in effect beside them. Operators request a change, restore a revision, or roll the applied revision out to the reporting sensors of the same group after a preview.
- **Findings**, **Observations** and **Placements**: every finding (filters by site, audience, rule and state), observation (with what the source sent and, for a token, its block) and placement your sensors have had. A finding's **STIX handoff** shows the exact STIX 2.1 bundle for the site's TAXII collection; an analyst or operator approves it.
- **Site destinations**: where each site's observation records go. An operator enables one from a profile the administrator opened to the site, tests it or disables it. What still waits for a disabled one is not sent.

Every change answers 403 when your role is too weak and is recorded with who made it. See [Operations](api.md#operations) for the API.

## Cloud connectors

The client's Decoys tab lists the client's [cloud connectors](cloud-tripwires.md#connector-settings-and-states) to MSSP roles and client admins: name, type, state (Not polled yet, OK, Failing, Disabled), the reason of a failing one and when it was last checked. MSSP admins add and edit connectors on **Settings, Cloud connectors**. One that stays at Not polled yet usually means that no `cloud-worker` is running.

## AI summaries

Every incident page explains the incident from a fixed playbook: what happened, how bad it is and what to do. This needs no AI. When the organization has an AI provider and the client allows it, the page also offers a summary on request; it shows whether it is being written, ready, out of date or failed, and who asked for it. See [AI](ai.md).

- **Settings, AI** (MSSP admins) adds or edits provider profiles and chooses the one in use, or none.
- The client's Settings tab has an **AI summaries** switch for administrators once a provider is chosen. Others see the state in words.
- **Decoy identity** on the client's Settings tab: the Windows domain the client's decoys claim, **Draw new identities**, and for each sensor the OS, names and versions its decoys drew ([Fingerprint resistance](fingerprinting.md)).
- **Decoy replies** on the client's Settings tab: whether the client's research decoys answer with the self-hosted model ([Decoy replies](llm-replies.md)), its switch for administrators, and why not when they do not. The onboarding wizard's first step sets it too (on by default). Settings, AI sets the mode, the provider and the daily budget.
- The onboarding plan step can show a reason beside each item. The order comes from the template; AI ranking is not built.

## Canary tokens

The client's Decoys tab has a Canary tokens section for organization administrators and client admins of that client. See [Canary tokens](canaries.md) for what a token is and what a hit records.

- The line under the heading names the DNS zone in use, or says "DNS tokens need a delegated zone" and points to `docs/canaries.md` in the repository (plain text, not a link) while `DF_CANARY_DNS_ZONE` is unset. Then the DNS kind is disabled in the form.
- **Create token**: kind, site, a label of up to 80 characters saying where you will plant it, and for a URL token the answer (a one pixel image or Not found). The new token's link or hostname is shown in a box to copy; Create another returns to the form. A refusal is shown under the form. The kind list has these groups. **Links** are the URL and DNS tokens and the email address. **Documents and files** and **Infrastructure** are the [file tokens](canaries.md#file-tokens) (Word, Excel, PDF, QR code, cloned-site script, Windows folder, sensitive command; kubeconfig, WireGuard configuration, MySQL dump): a new one says how to plant it and offers its file to download, and its row keeps both under What to plant. **Web apps** is the [web app trap](web-deception.md), which shows the `DF_WEB_TRAP_*` settings for your application. **Cloud** (AWS access key, Azure application, GCP service account) and **Identity** (Entra user, Active Directory user) are the [cloud and identity tripwires](cloud-tripwires.md): the form says what to create at the provider first, asks for the identifier its hits are found by and, where there is one, the bait secret, and warns when no connector of the client reads that kind. An Active Directory token's row offers its two scripts to download. The list also has a group **AI agents** with the four [AI-agent tripwires](ai-agent-tripwires.md): a decoy MCP server, a honey LLM API key, a canary document (which asks for its form: runbook, skill file or hidden paragraph) and a decoy agent card. They take no answer. A new one shows its lure text in a box to copy, and its table row keeps that text under "What to plant".
- The table lists each token's label, kind, site, state, hits and last hit, and its five newest hits with time, source, "+N folded", "link preview by <service>" and a link to the finding (`DF-n`) the hit raised. "+N more" counts hits not in that list. Disable and Enable act on one row at a time; a failure is shown in that row.

## Invitations and sign-out

Client admins invite people from the client's Settings tab. The box that appears after Invite shows the invitation page address (`<this console>/app/invite`) and the token in two separate boxes; send both through a channel you trust, because the token cannot be shown again. The invited person opens `/app/invite` (public, no sign-in), enters the token, a username and a password (12 to 128 characters), and then signs in at `/login/`, where the first sign-in adds a [second factor](sign-in.md). A token in `?token=` or `#token=` fills the field and is removed from the address bar. If the person is already signed in, only the token is sent and the role is added to that account.

The header has a Sign out button that returns to `/login/`.

If the session ends while you work, any call that gets a 401 sends you to `/login/` and back to the same console page; the trip test stops checking.

The shell is served with a Content-Security-Policy that allows only this origin (`default-src 'self'`, inline styles, `data:` images, no framing).

## Branding

The display name sets the page title and the header text (replaced by the logo when one is set). The primary and accent colours override the `--df-brand-primary` and `--df-accent` design tokens; only strict `#rrggbb` values are applied. The logo must be a PNG data URL (under 100 KiB in the wizard); anything else is ignored. Branding is stored in the organization and read through the [API](api.md).

## Develop it

The source is in `console/` (React 18, Vite, TypeScript). Run these from `console/`:

| Command | Purpose |
|---|---|
| `npm install` | Install dependencies |
| `npm run dev` | Vite dev server; proxies `/api`, `/login` and `/logout` to a manager on `127.0.0.1:19720`, so start the manager with `--port 19720` |
| `npm run typecheck` | Type-check the app and the e2e code |
| `npm test` | Unit tests (vitest, jsdom) |
| `npm run build` | Build to `deceptionfield/static/console` (git-ignored) |
| `npm run e2e` | Playwright end-to-end journey |

After a rebuild, restart the manager. It reads `index.html` on each request, but WhiteNoise indexes the built assets once at start, so new hashed files return 404 until a restart.

## End-to-end test

Run `npm run build`, then `npm run e2e`. Install the browser once with `npx playwright install chromium`. One journey covers the setup wizard, onboarding, the trip test, and signing out and in. A second journey, on Linux only, enrols an agent with the generated install command and sees its trip; it needs Go on `PATH` so the manager can build the agent, is skipped without it, and fails instead of skipping when `CI` is set. It runs against a real manager that `console/e2e/support/manager.py` starts on a free port with a throwaway Postgres database, using `DF_TEST_PG_HOST`, `DF_TEST_PG_PORT`, `DF_TEST_PG_USER` and `DF_TEST_PG_PASSWORD` as for pytest. Both are removed when the run ends.
