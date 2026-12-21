"""Helpers shared by the resource routers: error mapping and opaque keyset cursors."""
from contextlib import contextmanager
from datetime import datetime

from django.core import signing
from ninja.errors import HttpError

# Cursors are signed with the manager's secret: one the API did not issue is a 400 (API-489), so a caller cannot
# start a page at a position of its choosing. A cursor outlives neither a SECRET_KEY change nor this salt.
CURSOR_SALT = "deceptionfield.api.cursor"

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
    return signing.dumps(values, salt=CURSOR_SALT)


def _decode(value, ints):
    """The JSON list in a cursor: `ints` leading ints, then an aware ISO time, then an int id; else a 400."""
    try:
        *leading, at, pk = signing.loads(value, salt=CURSOR_SALT)
        at = datetime.fromisoformat(at)
        if (len(leading) != ints or at.tzinfo is None or type(pk) is not int
                or any(type(n) is not int for n in leading)):
            raise ValueError
    except (ValueError, TypeError, signing.BadSignature):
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
