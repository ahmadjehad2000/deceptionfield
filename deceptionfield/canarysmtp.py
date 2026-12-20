"""The canary SMTP service: the mail server for email tokens' addresses, `<ident>@<zone>`.

Point the zone's MX record at this service (it listens on 2525 in its container; publish it on 25). It accepts mail
only for the address of an active email token, answers 550 for any other recipient, and never relays. Of a message
it keeps the envelope sender, the name the sending server gave (HELO), the sending address and the subject, each
cut to 120 characters. It reads the body only to find where it ends, and keeps none of it: a message can carry
anything, including someone's real data.

No TLS and no authentication: mail servers deliver in clear when a server offers no STARTTLS. Stdlib only; the CLI
injects the recorder and the address loader, as for canary-dns.
"""
import asyncio
import email.header
import logging
import re

log = logging.getLogger(__name__)

KEPT_MAX = 120
LINE_MAX = 1024
DATA_MAX = 1024 * 1024  # Bytes of a message read; past it the message is refused, and nothing was kept anyway.
HEADERS_MAX = 16 * 1024  # Of a message, the part searched for its subject.
COMMANDS_MAX = 64
COMMAND_SECONDS = 30
SESSIONS_MAX = 32
RECIPIENTS_MAX = 16
IDENT = re.compile(r"^[a-z2-7]{26}$")
ADDRESS = re.compile(r"<([^<>\s]{0,320})>")


def _printable(value, limit=KEPT_MAX):
    text = value if isinstance(value, str) else value.decode("utf-8", "replace")
    return "".join(c if c.isprintable() else " " for c in text)[:limit].strip()


def subject(message: bytes) -> str:
    """The decoded Subject of a message's header block, or ""."""
    head = message[:HEADERS_MAX].split(b"\r\n\r\n", 1)[0]
    unfolded = re.sub(rb"\r\n[ \t]+", b" ", head)
    for line in unfolded.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"subject":
            try:
                parts = email.header.decode_header(value.decode("latin-1").strip())
                text = "".join(p.decode(c or "utf-8", "replace") if isinstance(p, bytes) else p for p, c in parts)
            except (LookupError, ValueError):
                text = value.decode("utf-8", "replace")
            return _printable(text)
    return ""


def recipient(argument: str, zone: str):
    """The ident of an email token's address in `RCPT TO:<...>`, or None for any other address."""
    match = ADDRESS.search(argument)
    if not match:
        return None
    local, _, domain = match.group(1).lower().rpartition("@")
    return local if domain == zone and IDENT.fullmatch(local) else None


class Session:
    """One SMTP conversation. `known(ident)` says whether an address is an active token's; `record(ident, source,
    detail)` must only queue the hit."""

    def __init__(self, reader, writer, zone, known, record):
        self.reader, self.writer, self.zone, self.known, self.record = reader, writer, zone, known, record
        peer = writer.get_extra_info("peername")
        self.source = peer[0] if peer else None
        self.helo, self.sender, self.idents = "", "", []

    async def send(self, line):
        self.writer.write(line.encode() + b"\r\n")
        await self.writer.drain()

    async def line(self):
        data = await asyncio.wait_for(self.reader.readline(), COMMAND_SECONDS)
        if not data:
            raise ConnectionError
        if not data.endswith(b"\n") or len(data) > LINE_MAX:
            raise ValueError
        return data.rstrip(b"\r\n").decode("utf-8", "replace")

    async def data(self):
        """The message up to its end marker; None when it is longer than DATA_MAX."""
        out = bytearray()
        while True:
            chunk = await asyncio.wait_for(self.reader.readline(), COMMAND_SECONDS)
            if not chunk:
                raise ConnectionError
            if chunk in (b".\r\n", b".\n"):
                return None if len(out) > DATA_MAX else bytes(out)
            if len(out) <= DATA_MAX:
                out += chunk[1:] if chunk.startswith(b"..") else chunk

    async def run(self):
        await self.send(f"220 mail.{self.zone} ESMTP")
        for _ in range(COMMANDS_MAX):
            command = await self.line()
            verb, _, argument = command.partition(" ")
            verb = verb.upper()
            if verb in ("HELO", "EHLO"):
                self.helo = _printable(argument)
                await self.send(f"250-mail.{self.zone}\r\n250-SIZE {DATA_MAX}\r\n250 8BITMIME" if verb == "EHLO"
                                else f"250 mail.{self.zone}")
            elif verb == "MAIL" and argument.upper().startswith("FROM:"):
                found = ADDRESS.search(argument)
                self.sender, self.idents = _printable(found.group(1) if found else argument[5:]), []
                await self.send("250 2.1.0 Ok")
            elif verb == "RCPT" and argument.upper().startswith("TO:"):
                ident = recipient(argument[3:], self.zone)
                if ident and self.known(ident) and len(self.idents) < RECIPIENTS_MAX:
                    self.idents.append(ident)
                    await self.send("250 2.1.5 Ok")
                else:
                    await self.send("550 5.1.1 No such user here")
            elif verb == "DATA":
                if not self.idents:
                    await self.send("554 5.5.1 No valid recipients")
                    continue
                await self.send("354 End data with <CR><LF>.<CR><LF>")
                message = await self.data()
                if message is None:
                    await self.send("552 5.3.4 Message too big")
                    continue
                detail = {"sender": self.sender, "helo": self.helo, "subject": subject(message)}
                for ident in dict.fromkeys(self.idents):
                    if self.source:
                        self.record(ident, self.source, detail)
                self.idents = []
                await self.send("250 2.0.0 Ok: queued")
            elif verb == "RSET":
                self.sender, self.idents = "", []
                await self.send("250 2.0.0 Ok")
            elif verb == "NOOP":
                await self.send("250 2.0.0 Ok")
            elif verb == "VRFY":
                await self.send("252 2.0.0 Cannot verify")
            elif verb == "QUIT":
                await self.send("221 2.0.0 Bye")
                return
            else:
                await self.send("502 5.5.2 Command not recognized")
        await self.send("421 4.7.0 Too many commands")


async def serve(bind, zone, known, record, stop: asyncio.Event):
    """Accept SMTP sessions on `bind` until `stop` is set, SESSIONS_MAX at a time."""
    slots = asyncio.Semaphore(SESSIONS_MAX)

    async def handle(reader, writer):
        if slots.locked():
            writer.write(b"421 4.3.2 Too busy, try later\r\n")
            writer.close()
            return
        async with slots:
            try:
                await Session(reader, writer, zone, known, record).run()
            except (ConnectionError, ValueError, TimeoutError, OSError):
                pass
            finally:
                writer.close()

    server = await asyncio.start_server(handle, bind[0], bind[1], limit=LINE_MAX * 4)
    async with server:
        await stop.wait()
