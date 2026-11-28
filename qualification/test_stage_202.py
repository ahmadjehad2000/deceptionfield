from datetime import timedelta
from django.test import TestCase
from django.utils import timezone
from qualification import test_delivery_202
from deceptionfield.models import Commission, Delivery, Membership, Observation
from django.contrib.auth import get_user_model


class StageTests(TestCase):
    setUp = test_delivery_202.DeliveryContractTests.setUp
    submit = test_delivery_202.DeliveryContractTests.submit

    def test_configuration_does_not_establish_detection(self):
        self.assertEqual(self.submit(self.event).status_code, 200)
        obs = Observation.objects.get()
        sensor = obs.sensor
        sensor.desired = obs.revision
        sensor.save()
        user = get_user_model().objects.create_user("stage-viewer")
        member = Membership.objects.create(user=user, site=sensor.site, role="viewer")
        self.client.force_login(user)
        now = timezone.now()
        check = Commission.objects.create(revision=obs.revision,placement="reference",destination="search",
                                         actor="fixture",digest="test",issued=now,expires=now+timedelta(minutes=10))
        url = f"/api/v1/sensors/{sensor.pk}/commissions/{check.pk}/readiness/"
        stages = self.client.get(url).json()["stages"]
        self.assertEqual(stages["configured"]["state"],"confirmed")
        self.assertEqual(stages["applied"]["state"],"unknown")
        self.assertEqual(stages["reachable"]["state"],"unknown")
        check.evidence = obs
        check.save()
        job = Delivery.objects.get(evidence=obs,destination="search")
        job.verified = now
        job.save()
        stages = self.client.get(url).json()["stages"]
        self.assertEqual(stages["reachable"]["state"],"confirmed")
        self.assertEqual(stages["observation_received"]["state"],"confirmed")
        self.assertEqual(stages["destination_query_visible"]["state"],"unknown")
        self.assertEqual(stages["detection_confirmed"]["state"],"unknown")
        sensor.retired = True
        sensor.save()
        self.assertEqual({s["state"] for s in self.client.get(url).json()["stages"].values()}, {"stale"})
        member.delete()
        self.assertEqual(self.client.get(url).status_code,404)
