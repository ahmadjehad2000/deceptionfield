"""Every request the PSA adapters send over a ticket's whole life (search, create, note, close, reopen, and the
console's test read), held against the vendor's OpenAPI description: the path and method exist, every query
parameter is one the operation declares, every body field is one its schema has, and every field the schema
requires is sent.

The descriptions are several megabytes each and are the vendors' to distribute, so they are not in the
repository: set `DF_PSA_SPECS` to a directory holding `autotask.json` (Autotask's Swagger, from
`https://<zone>.autotask.net/ATServicesRest/swagger/docs/v1`), `halopsa.json` (HaloPSA's, from
`https://halo.halopsa.com/api/swagger/v2/swagger.json`) and `connectwise.json` (ConnectWise's, from the
developer network, which needs a ConnectWise developer account). A file that is absent skips its vendor.
"""
import json
import os
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from deceptionfield import export, incidents, services, targets
from deceptionfield.models import DestinationProbe

from fakes import FakePsa
from test_psa import T0, destination, ingest, manifest

pytestmark = pytest.mark.django_db
SPECS = os.environ.get("DF_PSA_SPECS", "")
# vendor -> (the part of the fake's path that is the deployment's, not the description's; paths outside it).
PREFIX = {"connectwise": "/v4_6_release/apis/3.0", "autotask": "/ATServicesRest", "halopsa": "/api"}
OUTSIDE = {"halopsa": ("/auth/token",)}  # Halo's token endpoint belongs to its authorisation server.


def description(vendor: str) -> dict:
    path = Path(SPECS) / f"{vendor}.json"
    if not SPECS or not path.exists():
        pytest.skip(f"set DF_PSA_SPECS to a directory holding {vendor}.json")
    return json.loads(path.read_text("utf-8-sig"))


def resolve(document: dict, schema: dict) -> dict:
    while "$ref" in schema:
        node = document
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        schema = node
    if "allOf" in schema:
        merged = {"properties": {}, "required": []}
        for part in schema["allOf"]:
            part = resolve(document, part)
            merged["properties"].update(part.get("properties", {}))
            merged["required"] += part.get("required", [])
        return merged
    return schema


def operation(document: dict, method: str, path: str) -> tuple[str, dict]:
    for template, item in document["paths"].items():
        pattern = re.sub(r"\\\{[^/]+\\\}", "[^/]+", re.escape(template))
        if re.fullmatch(pattern, path, re.IGNORECASE) and method.lower() in item:
            return template, item[method.lower()] | {"shared": item.get("parameters", [])}
    raise AssertionError(f"{method} {path} is not in the vendor's description")


def body_schema(document: dict, found: dict) -> dict | None:
    if "requestBody" in found:  # OpenAPI 3.
        content = found["requestBody"]["content"]
        kind = next((kind for kind in content if "json" in kind), None)
        return resolve(document, content[kind]["schema"]) if kind else None
    for parameter in found.get("parameters", []):  # Swagger 2.
        if parameter.get("in") == "body":
            return resolve(document, parameter["schema"])
    return None


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest()))


@pytest.mark.parametrize("vendor", ["connectwise", "autotask", "halopsa"])
def test_a_tickets_whole_life_uses_only_what_the_vendor_describes(vendor, hq, tmp_path):
    document = description(vendor)
    with FakePsa(vendor) as fake:
        stored = destination(vendor, fake, tmp_path)
        ingest(hq, outcome="expired")
        incident = ingest(hq, at=T0 + timedelta(minutes=1))
        incidents.act("ana", incident.pk, "acknowledge")
        incidents.act("ana", incident.pk, "resolve", "benign")
        ingest(hq, at=T0 + timedelta(minutes=2))
        export.work()
        DestinationProbe.objects.create(revision=stored, actor="t")
        targets.probe_once()
        assert {kind: fake.count(kind) for kind in ("create", "note", "close", "reopen", "read")} == {
            "create": 1, "note": 4, "close": 1, "reopen": 1, "read": 1}
        requests = list(fake.requests)
    checked = set()
    for request in requests:
        parts = urlsplit(request.path)
        if parts.path in OUTSIDE.get(vendor, ()):
            continue
        assert parts.path.startswith(PREFIX[vendor])
        template, found = operation(document, request.method, parts.path[len(PREFIX[vendor]):])
        declared = {parameter["name"].lower() for parameter in found.get("parameters", []) + found["shared"]
                    if resolve(document, parameter).get("in", "query") == "query"}
        asked = {name.lower() for name in parse_qs(parts.query)}
        assert asked <= declared, f"{request.method} {template}: undeclared query {sorted(asked - declared)}"
        if request.body:
            schema = body_schema(document, found)
            assert schema is not None, f"{request.method} {template} takes no JSON body"
            sent = request.json()
            if schema.get("type") == "array":
                schema = resolve(document, schema["items"])
                assert isinstance(sent, list) and sent
                sent = sent[0]
            known = {name.lower() for name in schema.get("properties", {})}
            unknown = {name.lower() for name in sent} - known
            assert not unknown, f"{request.method} {template}: fields the schema lacks {sorted(unknown)}"
            missing = {name.lower() for name in schema.get("required", [])} - {name.lower() for name in sent}
            if request.method == "POST":
                assert not missing, f"{request.method} {template}: required fields not sent {sorted(missing)}"
        checked.add((request.method, template))
    assert len(checked) >= 3, checked  # Search or read, create, note and the status change, as the vendor paths them.
