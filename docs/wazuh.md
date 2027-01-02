# Wazuh

Deception Field's findings and its own health as Wazuh alerts, with ready rules in [`integrations/wazuh/`](../integrations/wazuh). They are tested against Wazuh 4.14 with records a manager really makes.

What you get:

- **One alert worth an email per incident**, and one more when it gets worse. An intruder who tries 300 passwords raises one alert of level 12, not 300. If the same address then uses a stolen password, that raises a level 15 alert of its own.
- **A headline that says what happened**: *a password stolen from web-02 was used on db-decoy, from 10.4.1.9 (INC-7)*; *j.doe touched a decoy file on web-02 with /usr/bin/less*; *the bait account "Backup export" was used, from 198.51.100.7*.
- **An alert when a decoy or sensor dies**, and a quiet line when it is back.

## Set it up

1. **On the Deception Field manager's host**, install the Wazuh agent and add the archive file to its `ossec.conf`, from [`agent-ossec.conf`](../integrations/wazuh/agent-ossec.conf). Every install writes that file: `DF_HOME/out/archive.ndjson`. Restart the agent.
2. **On the Wazuh manager**, copy the rules and the decoder, and restart:

   ```sh
   curl -fsSLo /var/ossec/etc/rules/deceptionfield_rules.xml \
     https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/main/integrations/wazuh/deceptionfield_rules.xml
   chown root:wazuh /var/ossec/etc/rules/deceptionfield_rules.xml
   curl -fsSLo /var/ossec/etc/decoders/deceptionfield_decoders.xml \
     https://raw.githubusercontent.com/ahmadjehad2000/deceptionfield/main/integrations/wazuh/deceptionfield_decoders.xml
   chown root:wazuh /var/ossec/etc/decoders/deceptionfield_decoders.xml
   systemctl restart wazuh-manager
   ```

3. **Test it**: touch a decoy, then look for rule 110802 to 110813 in the dashboard. To try one line without waiting, paste it into `/var/ossec/bin/wazuh-logtest`.

Without an agent on that host, send syslog instead ([Notifications](notifications.md#channels-and-profile-fields), `framing: newline`). These rules read the JSON file, not CEF.

## The rules

| Rule | Level | When |
|---|---|---|
| 110802 to 110805 | 5, 8, 12, 14 | An incident opened or got worse: low, medium, high, critical |
| 110810 | 15 | A planted password was used. Names the host it was stolen from |
| 110811 | 14 | A bait cloud key, application or account was used. Names it by its label |
| 110812, 110813 | 12 | Someone opened or changed a decoy file. Names the user and the program, and with 110813 the file |
| 110801 | 4 | The same incident again |
| 110851, 110852 | 8, 12 | A sensor, decoy, capture or destination is late, or has failed |
| 110850 | 3 | It works again |
| 110860 | 1 | The manager's heartbeat, when it is on |
| 110821, 110822 | 5, 7 | A hit, and who touched a decoy file, as [the machine itself wrote it](#without-the-manager) |
| 110823 | 12 | A machine says that the manager took decoys away from it |
| 110806, 110807 | 13, 15 | An [AI agent](ai-attackers.md) is very likely behind an incident, said once (15 for a stolen password or a bait account) |
| 110824 | 3 | A line a machine wrote into its system log |

Wazuh sends an email from level 12 by default (`email_alert_level`). If your ids clash, change all of these.

## Without the manager

Everything above comes from the Deception Field manager, so whoever takes the manager over can keep it quiet. An agent can [write each hit on its own machine too](agent.md#the-machines-own-log-of-hits). If a Wazuh agent runs there and reads the system's log, as it does by default, the lines arrive without the manager having a say.

The same hit then comes twice: as an incident from the manager, and as a quiet line from the machine. Rules 110821 and 110822 are below the level that sends an email. Raise them to 12 on machines where you want the email in any case. Each line has a `run` and a number `n`: a number left out is a line that did not arrive.

**The decoder is needed for these.** Wazuh reads JSON by itself only from a line without a program name, and a system log line has one: without `deceptionfield_decoders.xml` no rule matched them, which is how 0.2.7 and 0.2.8 shipped. An agent installed under a name of your own writes that name: change it in the decoder and in rule 110824. Tested with a running agent's lines in Wazuh 4.14; the Windows event log is not tested.

## Worth knowing

- **Wazuh's limit on emails** (`email_maxperhour`, 12 by default) is shared by everything Wazuh watches. These rules send one email per incident, but a busy day elsewhere can still use it up: send Deception Field's own [email or chat notices](notifications.md) as well, which do not pass through Wazuh.
- **A flood.** A scanner can raise thousands of findings in seconds, and the Wazuh agent drops events when its queue is full (5,000 by default). `agent-ossec.conf` raises the queue and the rate. The console keeps every finding whatever Wazuh drops.
- **Silence.** Wazuh has no rule for "this stopped arriving". Turn on the [heartbeat](monitoring.md#health-records), and either alert on its absence in the Wazuh dashboard's alerting plugin, or rely on Wazuh's own *agent disconnected* alert (rule 504) for the manager's host.
- **Who can see them.** Anyone with the Wazuh dashboard sees that you run decoys, and where. Give the group `deceptionfield` to a role of its own if that matters.
- **Bait cloud keys.** Reading the provider's log for the key is itself logged there. If Wazuh reads the same log, match on who made the call, not on the key's name anywhere in the line: Deception Field's connector names the key in its query.
