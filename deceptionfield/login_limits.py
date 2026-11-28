"""Cross-worker admission bounds for password verification against the trusted peer."""
from hashlib import sha256
import hmac

from django.conf import settings
from django.contrib.auth.views import LoginView
from django.db import connection, transaction
from django.http import HttpResponse


WINDOW_SECONDS = 300
BUCKETS = 16384


def bucket(namespace, value):
    # A fixed namespace bounds storage even if every login uses a fresh name.
    raw = hmac.digest(settings.SECRET_KEY.encode(), value.encode("utf-8"), sha256)
    return namespace * BUCKETS + int.from_bytes(raw[:4], "big") % BUCKETS


@transaction.atomic
def admit(peer, username):
    with connection.cursor() as cursor:
        cursor.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        seconds = cursor.fetchone()[0]
        window = seconds // WINDOW_SECONDS
        for key, limit in ((bucket(0, peer), 120), (bucket(1, username), 30),
                           (bucket(2, peer + "\0" + username), 12)):
            cursor.execute("""
                INSERT INTO deceptionfield_loginwindow (bucket, epoch_window, attempts)
                VALUES (%s, %s, 1)
                ON CONFLICT (bucket) DO UPDATE SET
                    attempts = CASE WHEN deceptionfield_loginwindow.epoch_window = EXCLUDED.epoch_window
                                    THEN deceptionfield_loginwindow.attempts + 1 ELSE 1 END,
                    epoch_window = EXCLUDED.epoch_window
                WHERE deceptionfield_loginwindow.epoch_window <> EXCLUDED.epoch_window
                   OR deceptionfield_loginwindow.attempts < %s
                RETURNING attempts
                """, [key, window, limit])
            if cursor.fetchone() is None:
                return WINDOW_SECONDS - seconds % WINDOW_SECONDS
    return 0


class BoundedLoginView(LoginView):
    def post(self, request, *args, **kwargs):
        peer = request.META.get("REMOTE_ADDR", "")[:128]
        username = request.POST.get("username", "")[:256].strip().casefold()
        wait = admit(peer, username)
        if wait:
            response = HttpResponse("Too many sign-in attempts. Try again later.", status=429,
                                    content_type="text/plain; charset=utf-8")
            response["Retry-After"] = str(wait)
            response["Cache-Control"] = "no-store"
            return response
        return super().post(request, *args, **kwargs)
