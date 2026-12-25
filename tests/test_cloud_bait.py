"""A bait secret and a bait bucket on Google Cloud (the MSSP ledger's #30), against a stand-in for Cloud Logging."""
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import breadcrumbs, canaries, cloud, export, services, tripwires
from deceptionfield.models import CanaryToken, CloudConnector, Delivery, Finding, Observation
from tests.api.factories import SYSTEM
from tests.test_cloud import GCP_READER, HONEY_ROBOT, MINUTE, PROJECT, clients, gcp, gcp_key, log_token, secret_file  # noqa: F401

pytestmark = pytest.mark.django_db
VAULT, STORE = "secretmanager.googleapis.com", "storage.googleapis.com"
READ = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
THIEF = "ci-deploy@acme-prod-1.iam.gserviceaccount.com"


@pytest.fixture
def bait(gcp):  # noqa: F811
    """A secret and a bucket, made an hour ago."""
    secret = canaries.create(SYSTEM, "a", "a1", "gcp_secret", "DB password", match=f"{PROJECT}/db-Admin")
    bucket = canaries.create(SYSTEM, "a", "a1", "gcp_bucket", "Old exports", match="gs://Acme-Old-Exports/", expected=[" Scan@acme.example "])
    CanaryToken.objects.update(created=timezone.now() - timedelta(hours=1))
    return secret, bucket


def poll(now):
    cloud.tick(now)
    connector = CloudConnector.objects.get(type="gcp")
    return connector.state, connector.reason


def test_a_read_names_the_bait_the_caller_and_what_was_done(gcp, bait):  # noqa: F811
    now = timezone.now()
    gcp.add(THIEF, now - 4 * MINUTE, "192.0.2.80", READ, resource="projects/123456789/secrets/db-Admin/versions/latest", service=VAULT, code=0)
    gcp.add("Mallory@Acme.example", now - 3 * MINUTE, "192.0.2.81", "storage.objects.list", resource="projects/_/buckets/acme-old-exports")
    assert poll(now) == ("ok", "")
    secret, bucket = Finding.objects.order_by("evidence__observed")
    assert (secret.rule, secret.severity, secret.title) == ("cloud-bait-read", "critical", "Bait secret or bucket read (DB password)")
    body = export.record(Delivery(kind="record", evidence=secret.evidence, destination="archive"))
    assert body["token"] == {"label": "DB password", "kind": "gcp_secret", "caller": THIEF, "did": READ,
                             "resource": "projects/123456789/secrets/db-Admin/versions/latest"}
    assert body["peer"] == "192.0.2.80" and body["action"] == "read"
    assert canaries.token_of(bucket.evidence)["caller"] == "mallory@acme.example"
    cloud.tick(now + 2 * MINUTE)
    assert Finding.objects.count() == 2  # Read again by the next poll, counted once.


@pytest.mark.parametrize("resource, hits", [
    (f"projects/{PROJECT}/secrets/db-Admin", 1), ("projects/123/secrets/db-Admin/versions/3", 1),
    ("projects/123/locations/europe-west3/secrets/db-Admin/versions/latest", 1),
    ("projects/123/secrets/db-Admin-2/versions/1", 0), ("projects/123/secrets/db-admin", 0), ("projects/123/secrets/old-db-Admin", 0),
    ("projects/another-project/secrets/db-Admin", 0), ("projects/123", 0)])
def test_only_the_exact_secret_counts(gcp, bait, resource, hits):  # noqa: F811
    now = timezone.now()
    gcp.add(THIEF, now - MINUTE, method=READ, resource=resource, service=VAULT)
    assert poll(now) == ("ok", "")  # A name that only looks alike is no fault of the connector's either.
    assert Finding.objects.count() == hits


@pytest.mark.parametrize("resource, hits", [("projects/_/buckets/acme-old-exports", 1), ("projects/_/buckets/acme-old-exports/objects/a/b.csv", 1),
                                            ("projects/_/buckets/acme-old-exports-2/objects/x", 0)])
def test_only_the_exact_bucket_counts(gcp, bait, resource, hits):  # noqa: F811
    now = timezone.now()
    gcp.add(THIEF, now - MINUTE, method="storage.objects.get", resource=resource)
    assert poll(now) == ("ok", "") and Finding.objects.count() == hits


def test_making_the_bait_and_expected_readers_are_quiet(gcp, bait):  # noqa: F811
    now = timezone.now()
    gcp.add(THIEF, now - 2 * timedelta(hours=1), method=READ, resource="projects/1/secrets/db-Admin", service=VAULT)  # Before the token.
    for n, method in enumerate(("CreateSecret", "AddSecretVersion", "SetIamPolicy")):
        gcp.add(THIEF, now - (n + 2) * MINUTE, method=f"google.cloud.secretmanager.v1.SecretManagerService.{method}", resource="projects/1/secrets/db-Admin", service=VAULT)
    for method in ("storage.buckets.create", "storage.objects.create", "storage.setIamPermissions"):
        gcp.add(THIEF, now - MINUTE, method=method, resource="projects/_/buckets/acme-old-exports/objects/x")
    gcp.add("scan@acme.example", now - MINUTE, method="storage.objects.list", resource="projects/_/buckets/acme-old-exports")
    assert poll(now) == ("ok", "") and not Finding.objects.exists()
    assert Observation.objects.get(outcome="bait-read").exception == "expected caller"  # Kept, without an alert.
    gcp.add(THIEF, now, method="storage.objects.list", resource="projects/_/buckets/acme-old-exports")
    cloud.tick(now + 2 * MINUTE)
    assert Finding.objects.count() == 1  # Someone else within the same minute is not folded into the expected one.


def test_a_refused_read_without_a_caller_still_counts(gcp, bait):  # noqa: F811
    now = timezone.now()
    gcp.add(None, now - MINUTE, "private", READ, resource="projects/1/secrets/db-Admin/versions/latest", service=VAULT)
    assert poll(now) == ("ok", "")
    evidence = Finding.objects.get().evidence
    assert evidence.peer == tripwires.UNKNOWN_SOURCE and "caller" not in canaries.token_of(evidence)


def test_a_bait_account_that_reads_the_bait_secret_is_both(gcp, bait):  # noqa: F811
    log_token("gcp_key", HONEY_ROBOT)
    now = timezone.now()
    gcp.add(HONEY_ROBOT, now - MINUTE, method=READ, resource="projects/1/secrets/db-Admin/versions/latest", service=VAULT)
    assert poll(now) == ("ok", "")
    assert sorted(Finding.objects.values_list("rule", flat=True)) == ["cloud-bait-read", "cloud-key-used"]


def test_one_question_asks_for_everything(gcp, bait):  # noqa: F811
    """Asking is written to the log too, so more bait must not mean more questions."""
    log_token("gcp_key", HONEY_ROBOT)
    cloud.tick(timezone.now())
    assert len(gcp.queries) == 1


def test_the_secret_holds_a_password_that_is_recognised_on_a_decoy(bait):
    secret, _ = bait
    word = secret.lure["password"]
    assert (word, f"honey:gcp_secret:{secret.pk}") in services.honey_passwords("a") and len(word) >= 16
    shown = canaries.lure(secret, None)
    assert shown["plant"].startswith(f"printf '%s' '{word}' | gcloud secrets create db-Admin --project={PROJECT} ") and shown["note"]
    assert "--public-access-prevention" in canaries.lure(bait[1], None)["plant"] and canaries.lure(bait[1], None)["expected"] == "scan@acme.example"
    assert breadcrumbs


def test_a_quote_in_a_secret_stays_inside_the_command():
    import subprocess
    _, lure = tripwires.plan("gcp_secret", f"{PROJECT}/x", "it's $(id) `id`", None)
    command = tripwires.plant("gcp_secret", lure).partition(" | ")[0]
    assert subprocess.run(["sh", "-c", command], capture_output=True, text=True).stdout == "it's $(id) `id`"


@pytest.mark.parametrize("kind, match, more, says", [
    ("gcp_secret", "db-admin", {}, "project-id/secret-name"), ("gcp_secret", f"{PROJECT}/a b", {}, "project-id/secret-name"),
    ("gcp_secret", "other-project-1/db", {}, "reads the project other-project-1"), ("gcp_bucket", "Not A Bucket", {}, "bucket's name"),
    ("gcp_bucket", "acme-x", {"secret": "x"}, "no secret"), ("gcp_bucket", "acme-x", {"expected": ["not-an-address"]}, "email address"),
    ("gcp_bucket", "acme-x", {"expected": [f"a{n}@b.example" for n in range(11)]}, "up to 10"),
    ("gcp_key", HONEY_ROBOT, {"expected": ["a@b.example"]}, "Only a bait secret or bucket")])
def test_what_makes_no_sense_is_refused(gcp, kind, match, more, says):  # noqa: F811
    with pytest.raises(ValueError, match=says):
        canaries.create(SYSTEM, "a", "a1", kind, "x", match=match, **more)
