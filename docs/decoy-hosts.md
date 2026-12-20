# Decoy hosts

A decoy host is an address on your LAN that no real device has. The [agent](agent.md) on a Linux, Windows or macOS host claims it next to its own address, and every decoy that agent serves also answers there. Nothing is configured to use the address, so whatever reaches it is sweeping the network: something on the LAN is looking for hosts it was never told about, the way a compromised device does before it moves on.

One agent can claim up to 16 addresses, IPv4 or IPv6: a handful of "servers" in a subnet costs one small machine.

## Turning it on

Add a `decoy-host` listener to the agent's manifest under **Operations, Deployments** in the console (edit the YAML, preview, then apply). Only an operator can edit a manifest.

```yaml
listeners:
  - {id: files, protocol: smb, port: 445}
  - {id: remote, protocol: rdp, port: 3389}
  - {id: hosts, protocol: decoy-host, addresses: [10.20.4.200, 10.20.4.201, 10.20.4.202]}
```

The rules for each address:

- An IPv4 address is private (10/8, 172.16/12, 192.168/16): never loopback, link-local, multicast, or a `.0` or `.255`.
- An IPv6 address is a unique local (`fd00::/8`) or global unicast one: never link-local (`fe80::`), multicast, loopback or IPv4-mapped. It is stored in its short form (`fd00:20::c8`).
- It is on a subnet one of the agent's interfaces is on. Otherwise the agent reports it as `off-subnet`.
- **It is outside your DHCP pool and every static range.** Before claiming an address the agent asks the LAN whether anyone has it, and gives it up the moment another device claims or asks for it. A DHCP server about to lease the address still loses a few seconds, so keep decoy addresses out of the pool.

A plan has at most one `decoy-host` listener. It goes only to an agent that says it can serve one (capability `decoy-host`): an agent running as root on Linux or macOS, or as an administrator (the service, as LocalSystem) on Windows. IPv6 addresses go only to an agent that also says `decoy-host-v6` (every such agent whose host has IPv6); another is sent the IPv4 addresses alone, or no listener when there are none. Any other agent is not sent the listener, and its health shows it as not supported. The Docker sensor cannot hold decoy hosts.

The agent's listeners must bind every address, which is the default (`--bind 0.0.0.0`).

## What the agent does

1. **Checks.** Before claiming an address it makes sure no device has it. For IPv4 on Linux and macOS it sends three ARP probes, one second apart (RFC 5227, from `0.0.0.0` so no device's cache changes). For IPv6, and for both on Windows, it adds the address and lets the operating system run its own duplicate address detection, and holds the address only once that passes. If any device answers, probes for the same address, or detection fails, the agent leaves the address alone and reports `in use`.
2. **Claims.** It adds the address as a `/32` (IPv4) or `/128` (IPv6), which adds no route; the host keeps sending from its own address. It marks the address as its own so it can take it back after a crash: on Linux an IPv4 address is labelled `<interface>:df` (`ip addr` shows `eth0:df`) and an IPv6 one carries `noprefixroute`; on Windows the address is never used as a source (`SkipAsSource`); on macOS it is an alias. It announces an IPv4 address with gratuitous ARP; the operating system answers neighbour solicitations for an IPv6 one.
3. **Watches.** It reads ARP and IPv6 neighbour discovery on the LAN. If another device claims the address (an ARP packet sent *from* it, a neighbour advertisement for it), or probes for it (a DHCP client checking its new lease, a duplicate address check), the agent removes the address at once and reports `claimed by <MAC>` or `wanted by <MAC>`. It does not try that address again until the plan changes.
4. **Releases.** It removes the address when the plan drops it, when the agent stops and when it is uninstalled. After a crash it takes back the addresses it marked.

How it reads the LAN on each system:

| System | Adds addresses with | Reads ARP and neighbour discovery with |
|---|---|---|
| Linux | netlink | a raw ARP socket and an ICMPv6 socket |
| macOS | `ifconfig ... alias` | `/dev/bpf`, with a filter that passes only ARP and neighbour discovery |
| Windows | the IP Helper API | Npcap, with the same filter. Without Npcap the addresses are still claimed and connections to them seen; who asks for them is not, and the listener's health says so |

The agent's health line for the listener is ready while it holds at least one address, and lists every address it could not hold: for example `10.20.4.202 in use; 10.30.0.9 off-subnet`.

## What it raises

| What happened | Event | Rule |
|---|---|---|
| A device asked the LAN where a decoy address is (an ARP request, or an IPv6 neighbour solicitation), which every sweep does, `nmap -sn` and SYN scans included | `probe` / `seen` on the `decoy-host` listener, from the device that asked, with its hardware address and `via` `arp` or `ndp` | `decoy-host-contacted` (medium, T1046 and T1018) |
| A device connected to any decoy listener on a decoy address, even sending nothing | `connect` on that listener; the evidence names the decoy address reached | `decoy-host-contacted`, or the protocol decoy's own rule when it says more (a sign-in, an attack) |
| An HTTP request to a decoy address | the request; its evidence names the decoy address reached | as above |

An ARP request is reported once per device and address in ten minutes. A router asks for an address on behalf of a device on another subnet, so an ARP request from your gateway means the sweep came from elsewhere. The connection that follows names the real source.

A scheduled scanner you trust (an inventory tool, a vulnerability scanner) can be excused like any other: an automation exception of reason `scheduled scanner` for its address covers every listener of the sensor.

## Limits

- **Root or administrator.** Claiming an address and reading the LAN need it (on Linux, `CAP_NET_ADMIN` and `CAP_NET_RAW`). The agent advertises `decoy-host` only when it has it.
- **IPv6 is found by asking less often.** Nobody sweeps a /64 address by address; IPv6 decoys are reached by tools that read neighbour caches, DNS or other hosts' configuration, and by anything that tries the addresses near real ones (`::200` next to `::100`). Pick addresses that look like the real servers'.
- **Windows: Npcap for who asks.** Without it only connections to the decoy addresses are seen.
- **One LAN.** The agent claims addresses on the subnets it is on. To cover another subnet, run an agent there.
- A device that already knows every live host (from DHCP logs or a switch's tables) never needs to ask for a decoy address. Decoy hosts catch discovery, not targeted moves: plant [breadcrumbs](breadcrumbs.md) for those.
