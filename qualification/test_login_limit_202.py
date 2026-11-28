from concurrent.futures import ThreadPoolExecutor
from django.contrib.auth import get_user_model
from django.db import close_old_connections
from django.test import TestCase, TransactionTestCase, override_settings

from deceptionfield.login_limits import admit
from deceptionfield.models import LoginWindow


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class PasswordRouteTests(TestCase):
    def test_forged_forwarding_header_does_not_reset_attempts(self):
        user = get_user_model().objects.create_user("fixture-operator", password="fixture-only-secret")
        for n in range(12):
            response = self.client.post("/login/", {"username": user.username, "password":"incorrect"},
                                        HTTP_X_FORWARDED_FOR=f"192.0.2.{n+1}")
            self.assertEqual(response.status_code, 200)
        valid = {"username":user.username, "password":"fixture-only-secret"}
        limited = self.client.post("/login/", valid)
        self.assertEqual(limited.status_code, 429)
        self.assertTrue(1 <= int(limited["Retry-After"]) <= 300)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(LoginWindow.objects.count(), 3)
        LoginWindow.objects.update(epoch_window=0)
        self.assertEqual(self.client.post("/login/", valid).status_code, 302)

    def test_rotating_peers_share_username_limit(self):
        allowed = [admit(f"192.0.2.{n}", "one-user") == 0 for n in range(1,32)]
        self.assertEqual(sum(allowed), 30)


class ConcurrentAdmissionTests(TransactionTestCase):
    def test_concurrent_database_workers_preserve_limit(self):
        def request(_):
            close_old_connections()
            try:
                return admit("127.0.0.1", "test")
            finally:
                close_old_connections()
        with ThreadPoolExecutor(max_workers=8) as workers:
            results = list(workers.map(request, range(30)))
        self.assertEqual(results.count(0), 12)
