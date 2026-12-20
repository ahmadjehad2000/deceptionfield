"""What Cowrie logged of an SSH session the sensor relayed to it.

The sensor passes an SSH decoy's connection to Cowrie byte for byte, so it sees only the client's version line
and byte counts: the sign-in and what the client typed are inside the encryption. Cowrie writes them to its JSON
log (`[output_jsonlog]` in deploy/cowrie.cfg), on a volume the sensor reads (`cowrie_log` in its config). Cowrie
names a connection by the address it came from, which is the sensor's own end of the relay: `src_port` is the
port the sensor connected from, so a session is matched exactly, not by time.

Standard capture keeps the user name, how many sign-ins were tried, whether one was let in, and how many
commands were typed; research capture adds the password, the commands (redacted like every excerpt) and the URLs
in them. Cowrie runs on a network with no route out, so a download it tries fails; the URL is what is kept.
"""
import asyncio
import json
import re
from datetime import datetime
from pathlib import Path

from . import capture

READ_MAX = 1 << 20  # Bytes of new log read at a time.
SESSIONS_MAX = 1024  # Sessions held while waiting for the relay that made them to ask.
EVENTS_MAX = 512  # Events kept of one session.
URL = re.compile(rb"\b(?:https?|ftp|tftp)://[^\s'\"<>|;&`)]+", re.I)
KEPT = ("cowrie.session.connect", "cowrie.login.success", "cowrie.login.failed", "cowrie.command.input",
        "cowrie.command.failed", "cowrie.session.file_download", "cowrie.session.file_download.failed",
        "cowrie.session.file_upload", "cowrie.client.kex", "cowrie.session.closed")


class Log:
    """Cowrie's JSON log, read from where it ended when the sensor started. A rotated or truncated file is read
    again from its start."""

    def __init__(self, path):
        self.path = Path(path)
        self.offset = None
        self.ident = None
        self.sessions = {}  # Cowrie session id -> events
        self.ports = {}  # The sensor's port -> Cowrie session id
        self.read()  # Where the log ends now: what it holds already is no relay's of this sensor's.

    def read(self):
        try:
            stat = self.path.stat()
        except OSError:
            return
        ident = (stat.st_dev, stat.st_ino)
        if self.offset is None:
            self.ident, self.offset = ident, stat.st_size
        elif ident != self.ident or stat.st_size < self.offset:
            self.ident, self.offset = ident, 0
        if stat.st_size <= self.offset:
            return
        try:
            with self.path.open("rb") as log:
                log.seek(self.offset)
                data = log.read(READ_MAX)
        except OSError:
            return
        end = data.rfind(b"\n") + 1
        if not end:
            if len(data) == READ_MAX:
                self.offset += len(data)  # One line longer than READ_MAX: not Cowrie's, skipped.
            return
        self.offset += end
        for line in data[:end].splitlines():
            self._take(line.strip(b"\x00 \r"))

    def _take(self, line):
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict) or event.get("eventid") not in KEPT or not isinstance(event.get("session"), str):
            return
        events = self.sessions.setdefault(event["session"], [])
        if len(events) < EVENTS_MAX or event["eventid"] == "cowrie.session.closed":
            events.append(event)
        if event["eventid"] == "cowrie.session.connect" and isinstance(event.get("src_port"), int):
            self.ports[event["src_port"]] = event["session"]
        while len(self.sessions) > SESSIONS_MAX:
            gone = next(iter(self.sessions))
            del self.sessions[gone]
            self.ports = {port: sid for port, sid in self.ports.items() if sid != gone}

    async def session(self, port, wait=3.0):
        """The events of the session the sensor relayed from `port`, once Cowrie logged it closed or `wait`
        seconds passed; None when Cowrie logged none."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait
        while True:
            self.read()
            sid = self.ports.get(port)
            events = self.sessions.get(sid, []) if sid else []
            if any(e["eventid"] == "cowrie.session.closed" for e in events) or loop.time() >= deadline:
                break
            await asyncio.sleep(0.1)
        if not sid:
            return None
        self.ports.pop(port, None)
        return self.sessions.pop(sid, None)


def _text(value):
    return value if isinstance(value, str) else ""


def _at(event):
    try:
        return datetime.fromisoformat(_text(event.get("timestamp")).replace("Z", "+00:00"))
    except ValueError:
        return None


def frames(events):
    """The commands typed, as terminal frames from the session's start (Cowrie's JSON log has no output)."""
    start = next((_at(e) for e in events if e["eventid"] == "cowrie.session.connect"), None)
    out = []
    for event in events:
        at = _at(event) if event["eventid"] == "cowrie.command.input" else None
        if at is not None and start is not None and at.tzinfo is not None and start.tzinfo is not None:
            typed = capture.redact(capture._raw(_text(event.get("input"))))[0].decode("ascii", "replace")
            out.append((max((at - start).total_seconds() * 1000, out[-1][0] if out else 0), "i", typed))
    return out


def detail(events, stream, research, replay=False):
    """`stream` (capture.stream's detail of the relayed connection) with what Cowrie logged of it: the sign-in
    as the credential, how it went as facts, the client's HASSH as its tool fingerprint, and with `research`
    the session (with `replay` too, the commands as terminal frames)."""
    logins = [e for e in events if e["eventid"] in ("cowrie.login.success", "cowrie.login.failed")]
    commands = [_text(e.get("input")) for e in events if e["eventid"] == "cowrie.command.input"]
    success = next((e for e in logins if e["eventid"] == "cowrie.login.success"), None)
    chosen = success or (logins[-1] if logins else None)
    facts = dict(stream["stream"].get("facts", {}))
    if logins:
        facts.update(logins=len(logins), logged_in="yes" if success else "no")
    if commands:
        facts["commands"] = len(commands)
    kex = next((e for e in events if e["eventid"] == "cowrie.client.kex"), None)
    hassh = _text(kex.get("hassh")) if kex else ""
    if re.fullmatch(r"[a-f0-9]{32}", hassh):
        facts["hassh"] = hassh
        stream["stream"]["tool_fp"] = capture.fingerprint("ssh", hassh)
    if facts:
        stream["stream"]["facts"] = {name: capture.printable(capture._raw(str(value)), capture.TEXT_MAX)
                                     for name, value in list(facts.items())[:capture.FACTS_MAX]}
    if chosen:
        stream["credential"] = capture.credential("ssh", _text(chosen.get("username")), _text(chosen.get("password")),
                                                  research)
    if research:
        typed = [capture.redact(capture._raw(command))[0] for command in commands]
        urls = [match.decode("ascii", "replace") for command in typed for match in URL.findall(command)]
        urls += [_text(e.get("url")) for e in events if e["eventid"].startswith("cowrie.session.file_download")
                 and _text(e.get("url"))]
        files = [{"name": _text(e.get("url") or e.get("filename")) or "upload", "size": e["size"] if isinstance(e.get("size"), int) else 0,
                  "sha256": e["shasum"]} for e in events
                 if e["eventid"] in ("cowrie.session.file_download", "cowrie.session.file_upload")
                 and re.fullmatch(r"[a-f0-9]{64}", _text(e.get("shasum")))]
        session = capture.session(typed, urls, files, logged_in=bool(success), frames=frames(events) if replay else ())
        if session:
            stream["session"] = session
    return stream
