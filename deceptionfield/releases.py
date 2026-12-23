"""Whether a newer release of deceptionfield is out.

The worker asks GitHub for this project's releases once a day, because the manager has no route to the internet; the
manager reads the row it leaves. The request is the same from every install: it names no version and carries nothing
about this one, though GitHub sees the address it comes from. `updates.check` turns it off, and
`updates.url` asks a copy of GitHub's answer on your own network instead.

Nothing of the answer is shown as it came. A tag counts only when it reads as a version (agentupdate.parse), and the
link to its notes is made here. Releases are ranked here too: GitHub's "latest" is whichever release was not marked a
pre-release, and a release candidate has been published without that mark."""
import json
import logging
import random
from datetime import timedelta

import httpx
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import config, upkeep
from .agentupdate import FINAL, parse

log = logging.getLogger(__name__)
PROJECT = "ahmadjehad2000/deceptionfield"
URL = f"https://api.github.com/repos/{PROJECT}/releases?per_page=30"
HEADERS = {"User-Agent": "deceptionfield", "Accept": "application/vnd.github+json"}
LIMIT = 2 * 1024 * 1024  # Thirty releases with long notes are well under it.
EVERY, RETRY = timedelta(hours=24), timedelta(hours=6)


def _row():
    from .models import ReleaseCheck
    # The first look comes minutes after the start, and not at one moment for every install set up by one script.
    return ReleaseCheck.objects.get_or_create(pk=1, defaults={"due": timezone.now() + timedelta(minutes=random.randint(1, 10))})[0]


def newest(rows, running: str) -> dict | None:
    """The newest release of GitHub's list for an install that runs `running`: finals only, unless it runs a
    pre-release itself. Anything that does not read as a version is left out."""
    current = parse(running)
    early = current is not None and current[3] != FINAL
    found = []
    for row in rows if isinstance(rows, list) else []:
        tag = row.get("tag_name") if isinstance(row, dict) else None
        rank = parse(tag) if isinstance(tag, str) and len(tag) <= 40 else None
        if rank is None or row.get("draft") or ((row.get("prerelease") or rank[3] != FINAL) and not early):
            continue
        found.append((rank, tag.strip(), row.get("published_at")))
    if not found:
        return None
    _rank, tag, at = max(found, key=lambda f: f[0])
    try:
        published = parse_datetime(at) if isinstance(at, str) else None
    except ValueError:
        published = None
    return {"tag": tag, "published": published if published and timezone.is_aware(published) else None}


def _who() -> str:
    return "The mirror" if config.value("updates.url") else "GitHub"


def _ask(client) -> list:
    with client.stream("GET", config.value("updates.url") or URL, headers=HEADERS) as response:
        if response.status_code != 200:
            raise ValueError(f"{_who()} answered {response.status_code}")
        body = bytearray()
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > LIMIT:
                raise ValueError("The answer was too large")
    try:
        rows = json.loads(bytes(body))
    except ValueError:  # Bad UTF-8 included.
        rows = None
    if not isinstance(rows, list):
        raise ValueError("The answer was not understood")
    return rows


def tick(now, client=None) -> bool:
    """Ask when it is due; whether it asked. Never raises for what GitHub or the network does."""
    from .models import ReleaseCheck
    if not config.value("updates.check"):
        return False
    row = _row()
    # Claimed first, so two workers ask once, and an attempt that dies is not repeated every minute.
    if not ReleaseCheck.objects.filter(pk=row.pk, due=row.due, due__lte=now).update(due=now + RETRY):
        return False
    own = client is None
    client = client or httpx.Client(timeout=10.0, follow_redirects=False)
    try:
        found = newest(_ask(client), upkeep.version())
        ReleaseCheck.objects.filter(pk=row.pk).update(
            checked=now, error="", tag=found["tag"] if found else "", published=found["published"] if found else None,
            due=now + EVERY + timedelta(minutes=random.randint(-30, 30)))
    except httpx.HTTPError as error:
        log.info("the check for a newer release got no answer: %s", type(error).__name__)
        ReleaseCheck.objects.filter(pk=row.pk).update(error=f"{_who()} could not be reached")
    except ValueError as error:
        ReleaseCheck.objects.filter(pk=row.pk).update(error=str(error)[:80])
    finally:
        if own:
            client.close()
    return True


def ask_now() -> None:
    """The next minute's run checks, whenever the last one was."""
    from .models import ReleaseCheck
    ReleaseCheck.objects.filter(pk=_row().pk).update(due=timezone.now())


def available() -> str | None:
    """The version of a release newer than this one, or None."""
    from .models import ReleaseCheck
    if not config.value("updates.check"):
        return None
    tag = ReleaseCheck.objects.filter(pk=1).values_list("tag", flat=True).first()
    current, latest = parse(upkeep.version()), parse(tag)
    return tag.removeprefix("v") if current and latest and latest > current else None


def status() -> dict:
    """What the console's Updates section shows. `version` is as DF_VERSION and the image tag spell it."""
    from .models import ReleaseCheck
    enabled = bool(config.value("updates.check"))
    row = ReleaseCheck.objects.filter(pk=1).first()
    latest = parse(row.tag) and row.tag if row else None
    return {"current": upkeep.version(), "build": upkeep.build(), "known": parse(upkeep.version()) is not None, "enabled": enabled,
            "available": available(), "latest": latest.removeprefix("v") if latest else None,
            "published": row.published if latest else None,
            "notes": f"https://github.com/{PROJECT}/releases/tag/{latest}" if latest else None,
            "checked": row.checked if row else None, "error": row.error if row else "",
            "waiting": bool(enabled and row and row.due <= timezone.now())}
