"""Inspect actual server-rendered pages on the named synthetic load database."""
import json
import os
from html.parser import HTMLParser
from time import monotonic

import django

django.setup()

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client
from deceptionfield.models import Finding, Membership, Site


class QueueRows(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and values.get("id", "").startswith("row-"):
            self.links[values["id"]] = values["href"]


def run():
    database = settings.DATABASES["default"]
    if database["NAME"] != "df202_load" or database["HOST"] != "127.0.0.1":
        raise ValueError("Only the disposable loopback load fixture is accepted")
    if set(Site.objects.values_list("pk", flat=True)) != {f"qa-{n}" for n in range(10)}:
        raise ValueError("Unexpected synthetic site inventory")
    user = get_user_model().objects.create_user("queue-review-" + os.urandom(4).hex())
    Membership.objects.create(user=user, site_id="qa-0", role="analyst")
    client = Client(HTTP_HOST="localhost")
    client.force_login(user)
    results = []
    observed = set()
    with connection.cursor() as cursor:
        cursor.execute("SET statement_timeout = '30s'")
    for page in (1, 2):
        start = monotonic()
        response = client.get("/cases/", {"site": "qa-0", "page": page})
        elapsed = monotonic() - start
        assert response.status_code == 200
        parser = QueueRows()
        parser.feed(response.content.decode("utf8"))
        assert parser.links and observed.isdisjoint(parser.links)
        ids = [int(key.removeprefix("row-")) for key in parser.links]
        assert Finding.objects.filter(pk__in=ids, evidence__sensor__site_id="qa-0").count() == len(ids)
        observed.update(parser.links)
        results.append(dict(page=page, returned=len(ids), server_seconds=round(elapsed,3)))
    foreign = client.get("/cases/", {"site":"qa-1"}).status_code
    assert foreign == 404
    return dict(total_findings=Finding.objects.count(),
                accessible_findings=Finding.objects.filter(evidence__sensor__site_id="qa-0").count(),
                pages=results, duplicate_page_rows=0, foreign_site_status=foreign,
                scope="Installed manager, sequential Django HTTP client requests, one analyst and one host; no browser timing or concurrent workload.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
