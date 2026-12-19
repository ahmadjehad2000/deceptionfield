"""Helpers shared by the resource routers: error mapping and opaque keyset cursors."""
import base64
import json
from contextlib import contextmanager
from datetime import datetime

from ninja.errors import HttpError

FORBIDDEN = "You do not have permission to do that"


def forbid():
    raise HttpError(403, FORBIDDEN)


@contextmanager
def service_errors():
    """Tenancy refusals: PermissionError is 403, a business-rule ValueError is 400 with its message."""
    try:
        yield
    except PermissionError as exc:
        raise HttpError(403, str(exc)) from exc
    except ValueError as exc:
        raise HttpError(400, str(exc)) from exc


def _encode(values):
    return base64.urlsafe_b64encode(json.dumps(values).encode()).decode().rstrip("=")


def _decode(value, ints):
    """The JSON list in a cursor: `ints` leading ints, then an aware ISO time, then an int id; else a 400."""
    try:
        *leading, at, pk = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
        at = datetime.fromisoformat(at)
        if (len(leading) != ints or at.tzinfo is None or type(pk) is not int
                or any(type(n) is not int for n in leading)):
            raise ValueError
    except (ValueError, TypeError):
        raise HttpError(400, "Invalid cursor") from None
    return (*leading, at, pk)


def encode_cursor(at, pk):
    return _encode([at.isoformat(), pk])


def decode_cursor(value):
    """Return (aware datetime, id) from a cursor made by encode_cursor; anything else is a 400."""
    return _decode(value, 0)


def encode_ranked_cursor(rank, at, pk):
    """A cursor for lists ordered by a rank, then a time, then an id (all descending)."""
    return _encode([rank, at.isoformat(), pk])


def decode_ranked_cursor(value):
    """Return (rank, aware datetime, id) from a cursor made by encode_ranked_cursor; anything else is a 400."""
    return _decode(value, 1)
