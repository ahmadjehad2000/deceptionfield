"""The console shell: one HTML file served for every /app/ path, never a file chosen by the request."""
import pytest
from django.test import Client as HttpClient
from django.test import override_settings

pytestmark = pytest.mark.django_db


@pytest.fixture
def built(tmp_path):
    (tmp_path / "index.html").write_text("<!doctype html><title>console</title>", "utf-8")
    (tmp_path / "secret.txt").write_text("secret", "utf-8")
    with override_settings(CONSOLE_DIR=tmp_path):
        yield tmp_path


@pytest.mark.parametrize("path", ["/app/", "/app/clients/x", "/app/secret.txt"])
def test_shell_serves_index_for_any_path(built, path):
    r = HttpClient().get(path)  # Anonymous: the console decides about login.
    assert r.status_code == 200 and r["Content-Type"].startswith("text/html")
    assert b"<title>console</title>" in r.content and b"secret" not in r.content
    assert "csrftoken" in r.cookies
    assert r["Cache-Control"] == "no-cache"


@pytest.mark.parametrize("path", ["/app/../x", "/app/%2e%2e/secret.txt", "/app/a%00b", "/app/..%2f..%2fetc/passwd"])
def test_traversal_never_reads_a_file(built, path):
    r = HttpClient().get(path)
    assert r.status_code in (200, 400, 404) and b"secret" not in r.content  # 400: a NUL (middleware.NulGuard).


def test_post_is_405(built):
    assert HttpClient().post("/app/").status_code == 405


def test_without_a_build_is_503_naming_the_command(tmp_path):
    with override_settings(CONSOLE_DIR=tmp_path):
        r = HttpClient().get("/app/")
    assert r.status_code == 503 and r["Content-Type"].startswith("text/plain")
    assert b"npm run build" in r.content and r["Cache-Control"] == "no-store"


CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


def test_shell_sends_a_content_security_policy(built):
    assert HttpClient().get("/app/")["Content-Security-Policy"] == CSP
