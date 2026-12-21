# Session replay

When a decoy shell lets an intruder in (research capture: the Telnet shell, and SSH through Cowrie), Deceptionfield records the session as a terminal saw it and plays it back in the incident's evidence.

## What is recorded

- **Telnet shell** (agents and sensors): every write the decoy made (the welcome, each prompt, each command's output) and each line the client typed, with the milliseconds since the shell started.
- **SSH through Cowrie** (sensors): the lines typed, timed from Cowrie's log. Cowrie's JSON log has no output, so the replay of an SSH session shows the typing only.

Each typed line is redacted as a command is: in a line that looks like it carries a secret (`AUTH ...`, `PASS ...`, a login line, an `Authorization:` or `Cookie:` header) the secret is replaced by `[redacted]`. Control characters other than tab, CR and LF are dropped, so a recording never holds escape sequences: the player shows text and never interprets anything. A session keeps at most 128 frames, 512 characters a frame and 16,384 characters in all; past that the rest is not kept (the commands list still is).

Nothing is recorded under standard capture. **Record sessions for replay** (`research.replay`, Settings → Capture and research) is on by default; turned off, it stops recording everywhere: the manager stops saying `replay` in its sync answer and agents and sensors strip the frames before they send a session.

## Watching it

Open the incident, then the finding's evidence: **Session replay** shows the whole session, with **Play**, a position slider and a speed of 1×, 2× or 8×. Pauses longer than two seconds play as two seconds. Typed lines are highlighted.

**Download .cast** (`GET /api/v1/findings/{id}/session.cast`) gives the recording in asciinema v2 format; play it with `asciinema play finding-12.cast`. A typed line is an `i` event and is also written as output, as the terminal echoed it.

Who can see it: anyone who can read the finding. A replay holds what the evidence already shows (the decoy's output and the redacted commands), nothing more.
