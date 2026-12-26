"""Work that only one worker does at a time, without holding a transaction open for it.

A lock on a row lasts as long as its transaction, and so does every other lock taken in it: a pass over hundreds of
hits would keep each site it stored something on closed until its end. An advisory lock belongs to the connection
instead, so each step of the pass can be a short transaction of its own. It ends with the connection too: a worker
that dies leaves nothing locked.
"""
from contextlib import contextmanager

from django.db import connection

DETECTIONS, PACKS = 0x6466_6465_7465, 0x6466_7061_636B


@contextmanager
def alone(key: int):
    """Whether this connection got the lock `key`; False at once when another has it."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [key])
        got = cursor.fetchone()[0]
    try:
        yield got
    finally:
        if got and connection.connection is not None and connection.is_usable():
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(%s)", [key])
