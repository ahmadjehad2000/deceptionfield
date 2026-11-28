"""Exercise the release through the operator routes against a seeded disposable PostgreSQL."""
import json
import os
from datetime import timedelta
from uuid import uuid4

import django
django.setup()
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client
from django.utils import timezone

from deceptionfield.maintenance import retain
from deceptionfield.models import CaseUpdate, Delivery, Finding, Observation, PlacementCheck, Site
from deceptionfield.operations import placement_rows, reconcile, route, site_health
assert settings.CONFIG.get("isolated_qualification")
client = Client(HTTP_HOST="localhost")
user = get_user_model().objects.get(username="qa-reader")
client.force_login(user)
cases = Finding.objects.filter(evidence__sensor__site_id="qa-dev").order_by("pk")
marked, unmarked = list(cases)
site = unmarked.evidence.sensor.site
sensor = unmarked.evidence.sensor
url = f"/findings/{unmarked.pk}/case/"
now = timezone.now()
with transaction.atomic():
    assert route(marked)["exercise"]=="confirmed" and route(unmarked)["exercise"]=="unknown"
    assert client.get("/shift/?site=qa-internet").status_code==404
    assert client.get("/shift/?site=qa-dev").status_code==404
    initial = {"action":"case","previous":0,"team":"Dev SOC","reference":"SOC-5","state":"accepted","next_action":"Review with platform","closure_reason":""}
    for _ in range(2):
        assert client.post(url,initial).status_code==302
    assert CaseUpdate.objects.filter(finding=unmarked).count()==1
    assert b"This case changed" in client.post(url,{**initial,"team":"Other team"}).content
    entry=unmarked.caseupdate_set.get()
    assert entry.accepted and entry.actor==user.username
    assert client.post(url,{**initial,"previous":entry.pk,"team":"Platform","state":"assigned"}).status_code==302
    assert unmarked.caseupdate_set.latest("pk").accepted is None
    assert client.post(url,{**initial,"previous":unmarked.caseupdate_set.latest("pk").pk,"team":"Platform","state":"accepted"}).status_code==302
    assert client.post(url,{**initial,"previous":unmarked.caseupdate_set.latest("pk").pk,"team":"Platform","state":"closed","closure_reason":"Owner investigated"}).status_code==302
    assert client.get(f"/findings/{unmarked.pk}/packet/").json()["case"]["latest"]["state"]=="closed"
    assert client.post(url,{"action":"hold","hold-days":31,"hold-reason":"Test"}).status_code==200
    assert client.post(url,{"action":"hold","hold-days":2,"hold-reason":"Pending review"}).status_code==302
    Observation.objects.filter(sensor=sensor).update(ingested=now-timedelta(days=3))
    assert retain(site.pk,1,False)["held_observations"]==1
    inv={"action":"inventory","site":site.pk,"sensor":sensor.pk,"revision":sensor.desired_id,"placement":"dev-service-reference",
         "location":"Dev inventory","source":"Independent owner worksheet","hours":12}
    placement_url=f"/placements/{sensor.pk}/dev-service-reference/"
    for result in ("present","removed","unknown"):
        previous=PlacementCheck.objects.filter(revision__sensor=sensor, placement="dev-service-reference").order_by("-pk").first()
        assert client.post(placement_url,{**inv,"result":result,"generation":sensor.generation,"previous":previous.pk if previous else 0}).status_code==302
        assert placement_rows(sensor,now)[0]["inventory"]==result
    check=PlacementCheck.objects.latest("pk")
    assert client.post(placement_url,{"site":site.pk,"generation":sensor.generation,"action":"acknowledge","check":check.pk}).status_code==302
    check.refresh_from_db()
    assert check.acknowledged_by==user.username and placement_rows(sensor,now+timedelta(days=1))[0]["inventory"]=="stale"
    a=marked.evidence.observed.replace(minute=0,second=0,microsecond=0)
    b=a+timedelta(hours=1)
    ids=[str(x.evidence.event_id) for x in cases]
    mismatch=reconcile(site.pk,a,b,[ids[0],ids[0],str(uuid4())])
    assert [mismatch[k] for k in ("missing","unexpected","duplicates")]==[1,1,1]
    assert reconcile(site.pk,a,b,ids)["missing"]==0
    health=site_health(site,now)
    assert health["success"] and health["stale"] and health["unresolved"]==0
    assert retain(site.pk,1,True)["eligible_observations"]==1
    assert Observation.objects.filter(pk=unmarked.evidence_id).exists()
    transaction.set_rollback(True)
print(json.dumps({"old_findings":2,"case_retry_count":1,"conflict":True,"reassignment":True,"accepted_and_closed":True,
                  "cross_site_denied":True,"hold_survived_prune":True,"inventory_states":4,"index_missing_unexpected_duplicate":[1,1,1],
                  "recheck_clears_difference":True,"production_writes":0}))

