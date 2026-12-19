"""docs/api.md must mention every route the API publishes. Needs a database, so it lives apart from test_docs.py."""
from pathlib import Path
import re

import pytest
from django.test import Client as HttpClient

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.django_db


def test_api_doc_lists_every_route(django_user_model):
    user = django_user_model.objects.create_user("docs-reader")
    http = HttpClient()
    http.force_login(user)
    response = http.get("/api/v1/openapi.json")
    assert response.status_code == 200
    schema = response.json()["paths"]
    wanted = {(method.upper(), path) for path, ops in schema.items() for method in ops}
    assert wanted
    doc = (ROOT / "docs" / "api.md").read_text("utf-8")
    documented = set(re.findall(r"`([A-Z]+) (/api/v1/[^`\s]*)`", doc))
    missing = sorted(wanted - documented)
    assert not missing, f"docs/api.md does not document {missing}"
