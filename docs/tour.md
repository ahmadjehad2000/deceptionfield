# A tour in pictures

Every picture comes from `deceptionfield demo`, the same data `DF_DEMO=1` gives a new install. The full list of features is in [Everything it does](features.md).

<a href="screenshots/01-dashboard.png"><img src="screenshots/01-dashboard.png" alt="The insights dashboard: headline figures against the week before, findings over time by severity and the ATT&amp;CK techniques reached" width="760"></a>

**One sign-in on a fake file server, and you know who and from where.** impacket on workstation NWD-LT-0142 tried the domain account `j.morgan` on a decoy SMB server. The NTLM response was tested against the passwords you planted and not kept. From `deceptionfield demo`.

<a href="screenshots/07-lateral-movement.png"><img src="screenshots/07-lateral-movement.png" alt="The evidence of a critical lateral-movement finding: the user name j.morgan, the domain NORTHWIND and the workstation NWD-LT-0142 of an NTLM sign-in on a decoy SMB server, the client tool impacket, the packet capture and the ATT&amp;CK techniques" width="760"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Incidents that explain themselves</strong><br>
      What happened, how bad it is and what to do, the playbook's steps and what it did, an assignee and notes.<br><br>
      <a href="screenshots/02-incident.png"><img src="screenshots/02-incident.png" alt="An incident page: severity, source, assignee, the explanation, what to do and the playbook checklist"></a>
    </td>
    <td width="50%" valign="top">
      <strong>One queue across all clients</strong><br>
      Severity, state, client, site, source and assignee, from open to resolved.<br><br>
      <a href="screenshots/05-incidents-list.png"><img src="screenshots/05-incidents-list.png" alt="The incident list across clients"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>A client, and what is left to set up</strong><br>
      Everything of one client under one set of tabs: incidents, monitoring, agents, decoys, destinations and settings, with a checklist for whatever the onboarding skipped.<br><br>
      <a href="screenshots/04-client.png"><img src="screenshots/04-client.png" alt="A client's Overview: its tabs, incidents, the Finish setting up checklist and its agents"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Monitoring per client</strong><br>
      The same insights for one client, for your analysts and for the client's own read-only portal.<br><br>
      <a href="screenshots/03-client-monitoring.png"><img src="screenshots/03-client-monitoring.png" alt="A client's monitoring page: figures, findings over time and techniques reached"></a>
    </td>
  </tr>
  <tr>
    <td colspan="2" valign="top">
      <strong>Can anyone reach the decoys?</strong><br>
      The client's agents try each other's decoys and send nothing. A decoy behind a closed firewall is as silent as a quiet network: this tells them apart.<br><br>
      <a href="screenshots/17-check-reach.png"><img src="screenshots/17-check-reach.png" alt="Check reach: one machine reaches 31 of 31 decoys, another 3 of 31, with the reasons"></a>
    </td>
  </tr>
</table>

**Watch the session back.** A research shell records what the intruder saw and typed. It plays in the evidence, with passwords redacted, and downloads as an asciinema recording.

<a href="screenshots/12-session-replay.png"><img src="screenshots/12-session-replay.png" alt="A Telnet session replayed in the console: the login as root, uname and a wget of a payload" width="760"></a>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>One address, every client it touched</strong><br>
      Where it is, whose network, which blocklists list it, what it did at each client and which sources share its passwords or tools.<br><br>
      <a href="screenshots/08-source.png"><img src="screenshots/08-source.png" alt="A source page for 198.51.100.77: location, network, blocklists and its activity at two clients"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Campaigns across clients</strong><br>
      Sources that used the same tool or tried the same password, compared by keyed digest: the password itself is never shown.<br><br>
      <a href="screenshots/13-campaigns.png"><img src="screenshots/13-campaigns.png" alt="The campaigns page: two sources at two clients sharing a password digest and a tool fingerprint"></a>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Detections you write</strong><br>
      YAML in the console, checked with the line of any mistake, and a backtest over 30 days before you save.<br><br>
      <a href="screenshots/09-detection.png"><img src="screenshots/09-detection.png" alt="The detection editor with a YAML rule and its backtest results"></a>
    </td>
    <td width="50%" valign="top">
      <strong>Playbooks, on when you want them</strong><br>
      Fourteen packs by use case, each on for every client, one client, or in dry run.<br><br>
      <a href="screenshots/11-playbooks.png"><img src="screenshots/11-playbooks.png" alt="Playbook packs grouped by use case, with their steps and actions"></a>
    </td>
  </tr>
</table>

**Evidence of what was asked.** A web app trap's decoy route, the request, the tool's user agent and the technique. Forwarded headers are kept as evidence, never trusted as the client's address.

<a href="screenshots/06-evidence.png"><img src="screenshots/06-evidence.png" alt="A finding's evidence: a request for /.env on a web app trap by Nuclei" width="760"></a>

**The packets, when you turn them on.** With packet capture on for an agent, the attacker's conversation with the decoy is kept encrypted: a pcapng for Wireshark and a transcript in the console, for an MSSP admin only and audited.

<a href="screenshots/10-packet-capture.png"><img src="screenshots/10-packet-capture.png" alt="A finding's packet capture: an SMB negotiate from the attacker and the decoy's answer as a hex and text transcript" width="760"></a>

<table>
  <tr>
    <td width="33%" valign="top">
      <strong>Every setting in the console</strong><br>
      A value in <code>manager.toml</code> pins it and shows locked.<br><br>
      <a href="screenshots/14-settings.png"><img src="screenshots/14-settings.png" alt="Settings, Capture and research: what decoys keep, retention, session recording and packet capture"></a>
    </td>
    <td width="33%" valign="top">
      <strong>Health and backups</strong><br>
      Every service and its version, the database, the queue, the last backup and a diagnostics bundle.<br><br>
      <a href="screenshots/15-health.png"><img src="screenshots/15-health.png" alt="Settings, Health and backups: services running, database up to date, the last backup"></a>
    </td>
    <td width="33%" valign="top">
      <strong>Threat intel by pull</strong><br>
      Campaign windows, MISP and Suricata settings, and feed tokens that read nothing else.<br><br>
      <a href="screenshots/16-feeds.png"><img src="screenshots/16-feeds.png" alt="Settings, Threat intel: campaign window, MISP feed and Suricata rule settings"></a>
    </td>
  </tr>
</table>
