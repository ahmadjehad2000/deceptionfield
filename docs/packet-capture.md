# Packet capture

Packet capture is **off** for every agent until an MSSP admin turns it on for that agent. While it is on, the
agent keeps the packets of its own decoy ports in memory, and after each hit it sends the manager the packets of
that conversation: only the attacker's address talking to that decoy port, from 30 seconds before the hit to 60
seconds after it. Nothing else the host sends or receives is captured, kept or sent.

The manager keeps each capture encrypted, for 14 days. An MSSP admin can download it as a pcapng file for
Wireshark or tcpdump, or read its payload in the console as a transcript.

It works on agents on Linux, macOS and Windows. The Docker sensor does not capture packets.

## Turning it on

1. **Check the host.** In the console, open the agent (**Clients → client → Agents → the agent**), then the
   **Setup** tab. Download the setup script for the agent's OS and run it on the host (see [Setup scripts](#setup-scripts)). It ends with the agent's own
   check, `deceptionfield-agent capture check`, which prints the backend it will use:

   ```json
   {"available":true,"backend":"af_packet","os":"linux"}
   ```

2. **Turn it on.** On the **Settings** tab, an MSSP admin turns **Packet capture** on and can change the
   settings below. The change is in the audit log (`sensor.packet-capture`). The agent starts at its next sync,
   within a minute.

3. **Check it is capturing.** The **Status** tab shows the capture backend, packets seen and dropped, and the
   memory the ring uses. A capture that is on but not capturing is a failure there and in monitoring; one dropping
   over 5% of packets is a warning.

| Setting | Default | Range | What it does |
|---|---|---|---|
| `before_s` | 30 | 0–300 | Seconds of the conversation kept before the hit |
| `after_s` | 60 | 0–600 | Seconds after the hit the agent waits for, then sends |
| `ring_mb` | 64 | 8–512 | Memory the agent keeps packets in |
| `snaplen` | 65535 | 64–65535 | Bytes kept of each packet |
| `daily_mb` | 200 | 1–2048 | The most the agent sends a day; past it the manager refuses, and the agent says so in its log |

## What is captured

- **Only decoy traffic.** The agent's kernel filter passes only TCP and UDP packets to or from the agent's decoy
  ports. The agent then cuts each capture down to one attacker address and one decoy port.
- **In memory.** Packets are held in a ring in the agent's memory, never written to the host's disk. The one
  exception is Windows without Npcap: pktmon writes its circular log to
  `%ProgramData%\Deceptionfield\pktmon`, readable by SYSTEM and Administrators, and the agent deletes each
  conversion after reading it.
- **One capture per conversation.** Several hits from one address on one port within the window share one
  capture.
- **Bounded.** One capture is at most 360 KB gzipped; a longer conversation keeps its first packets.
- **Checked by the manager.** The manager refuses a capture that holds any packet not to or from the hit's source
  address, or that is not bound to an event it already has from that agent.

## Where it is kept, and who sees it

- The manager stores each capture gzipped and **encrypted under its secret key** (Fernet, the key research
  passwords use) in `[capture] pcap_dir` (`${DF_HOME}/captures` in Compose). The database holds only its size,
  packet count, backend, SHA-256 and times.
- Captures are removed after **Packet capture retention** in Settings, Capture and research
  (`[capture] pcap_retention_days`, 14 days by default), and with their event when retention removes it.
- **Anyone who can read a finding** sees that it has a capture, and its size, packet count and backend.
- **Only an MSSP admin** can download a capture or read its transcript; both are in the audit log
  (`capture.download`, `capture.transcript`). A cleartext protocol's payload can hold a password, so the
  transcript is held to the same rule as [revealing a research password](research.md).

The transcript shows each TCP conversation with its two directions reassembled in order, and each UDP datagram,
up to **Transcript limit** (`[capture] payload_kb`, 256 KB by default). The console shows it as hex and text, the attacker's side and
the decoy's side in different colours. Bytes that came after a packet missing from the capture are shown after a
gap marker.

```toml
[capture]
# pcap_dir = "/captures"
# pcap_retention_days = 14   # 1 to 365
# payload_kb = 256           # 1 to 4096
```

## Backends

| OS | Backend | Needs |
|---|---|---|
| Linux | `af_packet`: an AF_PACKET socket with a kernel filter | Root (the agent's service runs as root). Nothing to install |
| macOS | `bpf`: the `/dev/bpf*` devices, one per active interface, at most 4 | Root (the agent's launchd service runs as root). Nothing to install |
| Windows | `npcap`: Npcap's `wpcap.dll`, loaded from `System32\Npcap` only | [Npcap](https://npcap.com/), installed by a person (see below) |
| Windows | `pktmon`: the Packet Monitor built into Windows | Windows 10 2004 or later, or Server 2022. Used when Npcap is not installed |

pktmon is one session for the whole system: while the agent captures with it, another tool starting `pktmon`
stops the agent's capture, and the Status tab shows the error. Install Npcap where that matters. pktmon records
nothing of a connection to the host's own addresses, so a decoy hit from the same machine (a test from the host
itself) has no packets to upload; a hit from another host does.

### Npcap's licence

The free edition of Npcap may be installed on up to five systems by a person running its installer; it may not be
installed silently or redistributed. Deception Field never bundles or installs Npcap for you. The Windows setup
script, run with `-InstallNpcap` by a person at the console, downloads the current installer from npcap.com,
checks that it is signed by its publisher, and opens it for that person to click through. To deploy Npcap through
an RMM, buy [Npcap OEM](https://npcap.com/oem/), or let the agent use pktmon.

## Setup scripts

The console's **Setup** tab, and `GET /api/v1/capture-setup/{linux|macos|windows}`, give the script for each OS.
They hold no token or address, so one script serves every host, and they can run from an RMM as root or SYSTEM.
They exit 0 when the host is ready, 1 when it is not (with the reason on the last line) and 2 when no agent is
installed. `DF_AGENT_BIN` points them at an agent installed somewhere other than the default.

| OS | Script | What it does |
|---|---|---|
| Linux | `deceptionfield-capture-setup-linux.sh` | Checks root, AF_PACKET (loads `af_packet` if needed), free memory, and that the agent's service runs as root |
| macOS | `deceptionfield-capture-setup-macos.sh` | Checks root and the BPF devices; `--raise-bpf 256` raises `debug.bpf_maxdevices` until restart |
| Windows | `deceptionfield-capture-setup-windows.ps1` | Checks Administrator, then Npcap, else pktmon; `-InstallNpcap` at the console installs Npcap as above |

Each ends with `deceptionfield-agent capture check`.

## API

See [the API reference](api.md): `PUT /api/v1/sensors/{name}/packet-capture`, `GET /api/v1/findings/{id}/captures`,
`GET /api/v1/captures/{id}` and `GET /api/v1/captures/{id}/transcript`. Agents upload to `POST /wire/captures/`
with their sensor credential.
