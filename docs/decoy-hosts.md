# Decoy hosts

A decoy host is an address on your LAN that no real device has. The [agent](agent.md) on a Linux host claims it next to its own address, and every decoy that agent serves also answers there. Nothing is configured to use the address, so whatever reaches it is sweeping the network: something on the LAN is looking for hosts it was never told about, the way a compromised device does before it moves on.

One Linux agent can claim up to 16 addresses: a handful of "servers" in a subnet costs one small machine.

## Turning it on

Add a `decoy-host` listener to the agent's manifest under **Operations, Deployments** in the console (edit the YAML, preview, then apply). Only an operator can edit a manifest.

```yaml
listeners:
  - {id: files, protocol: smb, port: 445}
  - {id: remote, protocol: rdp, port: 3389}
  - {id: hosts, protocol: decoy-host, addresses: [10.20.4.200, 10.20.4.201, 10.20.4.202]}
```

The rules for each address:

- It is a private IPv4 address (10/8, 172.16/12, 192.168/16): never loopback, link-local, multicast, or a `.0` or `.255`.
- It is on a subnet one of the agent's interfaces is on. Otherwise the agent reports it as `off-subnet`.
- **It is outside your DHCP pool and every static range.** Before claiming an address the agent asks the LAN whether anyone has it, and gives it up the moment another device claims or asks for it. A DHCP server about to lease the address still loses a few seconds, so keep decoy addresses out of the pool.

A plan has at most one `decoy-host` listener. It goes only to an agent that says it can serve one (capability `decoy-host`): an agent running as root on Linux. Any other agent is not sent the listener, and its health shows it as not supported. Windows and macOS agents and the Docker sensor cannot hold decoy hosts.

The agent's listeners must bind every address, which is the default (`--bind 0.0.0.0`).

## What the agent does

1. **Probes.** It sends three ARP probes for the address, one second apart (RFC 5227, from `0.0.0.0` so no device's cache changes). If any device answers or probes for the same address, the agent leaves it alone and reports `in use`.
2. **Claims.** It adds the address to the interface as a `/32`, labelled `<interface>:df` (`ip addr` shows `eth0:df`), and announces it with gratuitous ARP. A `/32` adds no route, and the host keeps sending from its own address.
3. **Watches.** It reads every ARP packet on the LAN. If another device claims the address (an ARP packet sent *from* it), or probes for it (a DHCP client checking its new lease), the agent removes the address at once and reports `claimed by <MAC>` or `wanted by <MAC>`. It does not try that address again until the plan changes.
4. **Releases.** It removes the address when the plan drops it, when the agent stops and when it is uninstalled. After a crash it takes back the addresses it labelled.

The agent's health line for the listener is ready while it holds at least one address, and lists every address it could not hold: for example `10.20.4.202 in use; 10.30.0.9 off-subnet`.

## What it raises

| What happened | Event | Rule |
|---|---|---|
| A device asked the LAN where a decoy address is (an ARP request), which every sweep does, `nmap -sn` and SYN scans included | `probe` / `seen` on the `decoy-host` listener, from the device that asked, with its hardware address | `decoy-host-contacted` (medium, T1046 and T1018) |
| A device connected to any decoy listener on a decoy address, even sending nothing | `connect` on that listener; the evidence names the decoy address reached | `decoy-host-contacted`, or the protocol decoy's own rule when it says more (a sign-in, an attack) |
| An HTTP request to a decoy address | the request; its evidence names the decoy address reached | as above |

An ARP request is reported once per device and address in ten minutes. A router asks for an address on behalf of a device on another subnet, so an ARP request from your gateway means the sweep came from elsewhere. The connection that follows names the real source.

A scheduled scanner you trust (an inventory tool, a vulnerability scanner) can be excused like any other: an automation exception of reason `scheduled scanner` for its address covers every listener of the sensor.

## Limits

- **Linux agents only.** Claiming an address and reading raw ARP need `CAP_NET_ADMIN` and `CAP_NET_RAW`. The agent advertises `decoy-host` only when it runs as root.
- **IPv4 only.** An IPv6 sweep of a /64 does not find addresses by asking, so a decoy there would rarely be reached.
- **One LAN.** The agent claims addresses on the subnets it is on. To cover another subnet, run an agent there.
- A device that already knows every live host (from DHCP logs or a switch's tables) never needs to ask for a decoy address. Decoy hosts catch discovery, not targeted moves: plant [breadcrumbs](breadcrumbs.md) for those.
