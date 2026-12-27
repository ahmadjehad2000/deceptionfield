"""Whether a newer release is out (releases.py): what is asked, what counts as newer, and who is told."""
from datetime import timedelta

import httpx
import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import config, releases, upkeep
from deceptionfield.models import ReleaseCheck

pytestmark = pytest.mark.django_db


def release(tag, **over):
    return {"tag_name": tag, "draft": False, "prerelease": False, "published_at": "2027-01-05T10:00:00Z", "body": "<b>notes</b>", **over}


@pytest.fixture
def github(monkeypatch):
    """A GitHub that answers `github.rows` (or a whole Response) and keeps what it was asked."""
    class Fake:
        rows, seen, version = [], [], "0.2.4"

        def handle(self, request):
            self.seen.append(request)
            if isinstance(self.rows, Exception):
                raise self.rows
            return self.rows if isinstance(self.rows, httpx.Response) else httpx.Response(200, json=self.rows)

        def look(self, now=None):
            ReleaseCheck.objects.update(due=timezone.now() - timedelta(minutes=1))
            return releases.tick(now or timezone.now(), httpx.Client(transport=httpx.MockTransport(self.handle)))
    fake = Fake()
    fake.seen = []
    monkeypatch.setattr(upkeep, "version", lambda: fake.version)
    releases._row()
    return fake


@pytest.mark.parametrize("running, tags, expected", [
    ("0.2.4", ["v0.2.5", "v0.2.10", "v0.2.9"], "0.2.10"),  # By number, not by text or by order.
    ("0.2.4", ["v0.2.4", "v0.2.3"], None),
    ("0.2.4", ["v0.2.5-rc.1"], None),  # Published without the pre-release mark, as v0.2.4-rc.2 was.
    ("0.2.4", ["nightly", "v9", "", "v0.2.5; rm -rf /"], None),
    ("0.2.4rc2", ["v0.2.4"], "0.2.4"),
    ("0.2.4rc2", ["v0.2.4-rc.3", "v0.2.4-rc.2"], "0.2.4-rc.3"),
    ("0.2.4rc2", ["v0.2.4-rc.1"], None),
    ("0.2.5", ["v0.2.5", "v0.2.5-hotfix"], "0.2.5-hotfix"),
    ("0.2.5-hotfix", ["v0.2.5-hotfix", "v0.2.5"], None),
    ("0.2.5-hotfix", ["v0.2.5-hotfix.2", "v0.2.6-rc.1"], "0.2.5-hotfix.2"),
    ("0.2.5-hotfix.2", ["v0.2.6", "v0.2.5-hotfix.3"], "0.2.6"),
    ("0.2.6-hf", ["v0.2.6-hf", "v0.2.6"], None),
    ("0.2.6-hf", ["v0.2.6-hf.2", "v0.2.6-hf"], "0.2.6-hf.2"),
    ("0.2.6-hf", ["v0.2.7", "v0.2.6-hf"], "0.2.7"),
    ("unknown", ["v0.2.5"], None),  # A development build.
])
def test_what_counts_as_newer(github, running, tags, expected):
    github.version, github.rows = running, [release(t) for t in tags]
    assert github.look()
    assert releases.available() == expected


def test_drafts_and_marked_pre_releases_are_left_out(github):
    github.rows = [release("v0.2.9", draft=True), release("v0.2.8", prerelease=True), release("v0.2.5")]
    github.look()
    assert releases.available() == "0.2.5"


def test_the_notice_goes_once_the_install_is_upgraded(github):
    github.rows = [release("v0.2.5")]
    github.look()
    assert releases.available() == "0.2.5"
    github.version = "0.2.5"
    assert releases.available() is None


def test_the_request_says_nothing_about_this_install(github):
    github.look()
    [request] = github.seen
    assert request.method == "GET" and str(request.url) == releases.URL and not request.content
    assert request.headers["user-agent"] == "deceptionfield"
    assert "0.2.4" not in str(request.url) + str(dict(request.headers))
    assert not {"cookie", "authorization", "referer"} & set(request.headers)


@pytest.mark.parametrize("answer, said", [
    (httpx.ConnectError("no route"), "GitHub could not be reached"),
    (httpx.ReadTimeout("slow"), "GitHub could not be reached"),
    (httpx.Response(403, json={"message": "<script>"}), "GitHub answered 403"),
    (httpx.Response(302, headers={"location": "http://169.254.169.254/"}), "GitHub answered 302"),
    (httpx.Response(200, content=b"\xff\xfe"), "The answer was not understood"),
    (httpx.Response(200, json={"tag_name": "v0.2.9"}), "The answer was not understood"),
    (httpx.Response(200, content=b" " * (releases.LIMIT + 1)), "The answer was too large"),
])
def test_a_failed_look_keeps_what_was_known_and_waits(github, answer, said):
    github.rows = [release("v0.2.5")]
    github.look()
    checked = releases.status()["checked"]
    github.rows, now = answer, timezone.now()
    assert github.look(now)
    status = releases.status()
    assert status["error"] == said and status["available"] == "0.2.5" and status["checked"] == checked
    assert ReleaseCheck.objects.get().due == now + releases.RETRY
    assert len(github.seen) == 2  # A redirect is not followed.


@pytest.mark.parametrize("junk", [[None, 7, "x", {}, {"tag_name": 5}, {"tag_name": "v" + "1" * 500}], [release("v0.2.5", published_at="2027-99-99T00:00:00Z")],
                                  [release("v0.2.5", published_at=[1])], []])
def test_junk_in_the_list_breaks_nothing(github, junk):
    github.rows = junk
    github.look()
    assert releases.status()["error"] == "" and releases.status()["published"] is None


def test_it_asks_once_a_day(github):
    now = timezone.now()
    assert github.look(now)
    client = httpx.Client(transport=httpx.MockTransport(github.handle))
    for hours in (0, 1, 12, 23):
        assert not releases.tick(now + timedelta(hours=hours), client)
    assert releases.tick(now + timedelta(hours=24, minutes=31), client)
    assert len(github.seen) == 2


def test_off_asks_nothing_and_shows_nothing(github):
    github.rows = [release("v0.2.5")]
    github.look()
    config.save("boss", "updates.check", False)
    assert not github.look() and len(github.seen) == 1
    assert releases.available() is None and releases.status()["enabled"] is False


def test_who_is_told(tenants, github):
    github.rows = [release("v0.2.5")]
    github.look()
    told = {}
    for name in ("boss", "analyst", "admin_a", "site_a1", "viewer_a"):
        http = HttpClient()
        http.force_login(tenants.users[name])
        me = http.get("/api/v1/me").json()
        told[name] = (me["version"], me["update"], http.get("/api/v1/settings/updates").status_code,
                      http.post("/api/v1/settings/updates/check").status_code)
    assert told == {"boss": ("0.2.4", "0.2.5", 200, 202), "analyst": ("0.2.4", None, 404, 404),
                    "admin_a": ("0.2.4", None, 404, 404), "site_a1": ("0.2.4", None, 404, 404),
                    "viewer_a": (None, None, 404, 404)}  # The client portal does not learn what the MSSP runs.


def test_the_updates_section_and_checking_now(tenants, github):
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    github.rows = [release("v0.2.5")]
    github.look()
    body = http.get("/api/v1/settings/updates").json()
    assert body["notes"] == "https://github.com/ahmadjehad2000/deceptionfield/releases/tag/v0.2.5"
    assert (body["current"], body["latest"], body["known"], body["waiting"]) == ("0.2.4", "0.2.5", True, False)
    assert "notes</b>" not in str(body)
    assert http.post("/api/v1/settings/updates/check").json()["waiting"] is True
    assert releases.tick(timezone.now(), httpx.Client(transport=httpx.MockTransport(github.handle)))
    assert http.get("/api/v1/settings/updates").json()["waiting"] is False
    config.save("boss", "updates.check", False)
    assert http.post("/api/v1/settings/updates/check").status_code == 409


def test_the_worker_looks_and_the_manager_never_does():
    import inspect

    from deceptionfield import export
    assert "releases.tick, now)" in inspect.getsource(export.minute)
    assert "httpx" not in inspect.getsource(releases.status) + inspect.getsource(releases.available) + inspect.getsource(releases.ask_now)
