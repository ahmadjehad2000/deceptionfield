"""Elasticsearch (the vendor's image, security on, TLS, an API key with only the rights the destination needs):
observation records through the `elastic` destination's bulk request, then read back with the mapping
Elasticsearch gave them. OpenSearch takes the same bulk request (its security plugin is off in the stack: the
destination authenticates with an Elasticsearch API key or not at all)."""
import base64
import time
import uuid

import httpx
import pytest

from conftest import LOCAL, destination, ingest, need, rows

pytestmark = pytest.mark.django_db
CLUSTERS = {"elasticsearch-9": ("dfv-elastic", "elastic"), "elasticsearch-8": ("dfv-elastic8", "elastic8"),
            "opensearch-3": ("dfv-opensearch", "opensearch")}
# What the destination does: make the index with its first record, write records under their own ids, find one
# again (the console's "verify"), and ask whether the index is there (the console's test).
RIGHTS = ["create_index", "index", "read", "view_index_metadata"]


class Cluster:
    def __init__(self, name, stack):
        container, port = CLUSTERS[name]
        need(container)
        self.name, self.secured = name, not name.startswith("opensearch")
        self.url = f"{'https' if self.secured else 'http'}://localhost:{stack['ports'][port]}"
        self.ca = stack["ca"] if self.secured else None
        self.other_ca = stack["other_ca"]
        self.admin = httpx.Client(base_url=self.url, timeout=30, verify=self.ca or True,
                                  auth=("elastic", stack["elastic"]["password"]) if self.secured else None)
        deadline = time.monotonic() + 300
        while True:
            try:
                if self.admin.get("/_cluster/health", params={"wait_for_status": "yellow"}).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                pytest.fail(f"{name} did not come up")
            time.sleep(3)

    def api_key(self, pattern: str) -> str:
        made = self.admin.post("/_security/api_key", json={"name": f"dfv-{uuid.uuid4().hex[:8]}", "role_descriptors": {
            "deceptionfield": {"indices": [{"names": [pattern], "privileges": RIGHTS}]}}})
        made.raise_for_status()
        return made.json()["encoded"]

    def profile(self, index: str, secret, key=None, **extra) -> dict:
        made = {"type": "elastic", "url": self.url, "index": index, **LOCAL, **extra}
        if self.secured:
            made.setdefault("ca_file", self.ca)
            made["key_file"] = secret(f"es-{uuid.uuid4().hex}.key", key or self.api_key("df-*"))
        return made


@pytest.fixture(scope="module", params=list(CLUSTERS))
def cluster(request, stack):
    return Cluster(request.param, stack)


def test_records_are_indexed_under_their_ids_with_a_date_and_the_ocsf_finding(cluster, hq, secret):
    from deceptionfield import export, targets
    from deceptionfield.models import Delivery, DestinationProbe

    index = f"df-verify-{uuid.uuid4().hex[:10]}"
    revision = destination("es", cluster.profile(index, secret), scope="site")
    first = DestinationProbe.objects.create(revision=revision, actor="t")
    targets.probe_once()
    first.refresh_from_db()
    assert first.result == "Reachable; the first record creates the index"
    incident = ingest(hq, peer="198.51.100.51")
    ingest(hq, peer="198.51.100.52")
    export.work()
    assert rows("es") == [("acknowledged", "")] * 2
    job = Delivery.objects.filter(destination="es").order_by("pk").first()
    key = f"{job.evidence.sensor_id}-{job.evidence.event_id}"
    document = cluster.admin.get(f"/{index}/_doc/{key}").json()["_source"]
    assert (document["id"], document["peer"], document["site"]) == (key, "198.51.100.51", "hq")
    assert document["ocsf"]["class_uid"] == 2004 and document["ocsf"]["finding_info"]["uid"] == str(incident.uid)
    mapping = cluster.admin.get(f"/{index}/_mapping").json()[index]["mappings"]["properties"]
    assert mapping["observed"]["type"] == mapping["ingested"]["type"] == "date"  # Time queries work as sent.
    assert mapping["ocsf"]["properties"]["time"]["type"] == "long"  # Epoch milliseconds, as OCSF has it.
    assert mapping["ocsf"]["properties"]["severity_id"]["type"] == "long"
    assert mapping["peer"]["fields"]["keyword"]["type"] == "keyword"  # Exact-match and aggregate on the source.
    cluster.admin.post(f"/{index}/_refresh")
    hits = cluster.admin.post(f"/{index}/_search", json={"query": {"range": {"observed": {
        "gte": "2026-12-01T00:00:00Z", "lt": "2026-12-02T00:00:00Z"}}}}).json()["hits"]["total"]["value"]
    assert hits == 2

    # A record sent twice (a worker that died before recording the answer) is one document.
    Delivery.objects.filter(pk=job.pk).update(state="queued", acknowledged=None)
    export.work()
    cluster.admin.post(f"/{index}/_refresh")
    assert cluster.admin.get(f"/{index}/_count").json()["count"] == 2
    assert cluster.admin.get(f"/{index}/_doc/{key}").json()["_version"] == 2
    # The console's "verify" finds it, and the console's test reaches the index.
    assert export.verify("es", job.evidence.sensor_id, job.evidence.event_id) is True
    probe = DestinationProbe.objects.create(revision=revision, actor="t")
    assert targets.probe_once() == 1
    probe.refresh_from_db()
    assert probe.result == "Index reachable"


def test_a_wrong_key_a_forbidden_index_and_an_untrusted_certificate_are_each_a_clear_failure(cluster, hq, secret):
    from deceptionfield import export

    if not cluster.secured:
        pytest.skip("the stack's OpenSearch runs without its security plugin")
    index = f"df-verify-{uuid.uuid4().hex[:10]}"
    destination("wrong-key", cluster.profile(index, secret, key=base64.b64encode(b"not-a-key:not-a-key").decode()), scope="site")
    destination("forbidden", cluster.profile(f"other-{uuid.uuid4().hex[:10]}", secret), scope="site")
    destination("wrong-ca", cluster.profile(index, secret, ca_file=cluster.other_ca), scope="site")
    ingest(hq, peer="198.51.100.53")
    export.work()
    assert rows("wrong-key") == [("rejected", "Bulk HTTP 401")]
    assert rows("forbidden") == [("rejected", "Bulk HTTP 403 · security_exception")]
    assert rows("wrong-ca") == [("delayed", "Destination certificate not trusted")]
    assert cluster.admin.head(f"/{index}").status_code == 404  # Nothing was written anywhere.
