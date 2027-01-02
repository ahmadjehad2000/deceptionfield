# When the attacker is an AI agent

Programs such as ARTEX let AI models plan and run an attack: they scan, read what they find, choose the next step and take it. The FBI warned in November 2026 of break-ins that took [less than three hours](https://techcrunch.com/2026/11/16/fbi-says-artex-ai-open-source-hacking-tool-used-to-breach-networks-in-under-three-hours/), most of them with passwords that were exposed or stolen.

Such an attacker has the weakness a person has: **it uses what it reads.** That is what decoys are made for.

1. **They hold up to being checked.** These programs ask the same thing twice and look whether what they did is still there. The agent's decoys pass: [Fingerprint resistance](fingerprinting.md#what-was-done-stays-done).
2. **They lead on.** A note in one decoy opens the next, with a password that exists nowhere else: [Trails](trails.md).
3. **They say who it is.** Every incident carries a verdict, with what says so.

## The verdict

| Verdict | It takes |
|---|---|
| **Very likely an AI agent** | They understood something, **and** the pace or a known name fits |
| **Likely an AI agent** | A known name; or they understood something and one weak sign fits |
| **A person or an AI agent** | They understood something |
| **No sign of an AI agent** | None of it. Scanners and ordinary malware end here |

| Sign | What counts |
|---|---|
| **Understood** | They used a password that lay in a decoy or on a machine, called a tool of a [decoy MCP server](ai-agent-tripwires.md), or did what a bait text tells its reader to do |
| **Pace** | They used what they read within 20 seconds of coming to the decoy, or took three steps from decoy to decoy of three minutes at most |
| **Name** | A user agent, a client version or a path that such a program was seen with. Each comes from a public report, named in `deceptionfield/data/ai_attackers.json` |
| **Weak** | It says it is Chrome and does not greet as Chrome does; it sends whole lines to a shell; or it came with three programs to three decoys within an hour |

A verdict rises and never falls. It is in the incident's API as `driver` (`verdict`, `text` and the `signs` with their times), and in notices as a line **Behind it** when it is *likely* or more.

**What follows from it.** An incident that is very likely an AI agent's is at least high. The playbook pack [Attack by an AI agent](playbook-packs.md) starts with cutting the source off: such an attack does not wait until you have read the logs.

## What it cannot tell

- **Nothing here is proof.** That is why the strongest verdict is *very likely*.
- **No alarm hangs on it.** Every touch of a decoy is reported as it always was, whatever the verdict.
- **A person with scripts can look like an agent**, and an agent that waits can look like a person. A name is easily changed. The one thing nobody can leave out is the first sign: to get on, they have to use what they read.
- **A company's proxy** that opens TLS greets in place of the browser behind it. So that sign is weak, and never counts alone.
- **Somebody you hired** to test you can look exactly like this. Mark their address as [expected](console.md#incidents) first.
- **The 20 seconds and the three minutes are first guesses.** They have not been measured against real agents and real people yet.

## What we do not do

Deceptionfield never attacks back. Other projects run code on the attacker's machine or try to get at their keys. That machine may belong to somebody who was broken into, and it is against the law in many countries. Our decoys open no connection and give nobody a program to run.
