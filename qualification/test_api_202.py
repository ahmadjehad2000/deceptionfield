from django.test import Client, TestCase

from qualification.dashboard_acceptance import fixture
from deceptionfield.models import ApiMutation, Change, Membership, Sensor, Site


class ManagementApiTests(TestCase):
    def test_generation_idempotency_roles_and_csrf(self):
        user, site, sensor = fixture(self.client)
        url = f"/api/v1/sensors/{sensor.pk}/deployment/"
        original = self.client.get(url)
        body = original.json()["manifest"]
        body["assets"]["guide"] = "Synthetic guide"
        headers = {"If-Match": original["ETag"], "Idempotency-Key": "example-key-0001"}
        def apply(fields):
            return self.client.put(url, body, content_type="application/json", headers=fields)
        self.assertEqual(apply({}).status_code, 428)
        secure = Client(enforce_csrf_checks=True)
        secure.force_login(user)
        self.assertEqual(secure.put(url, body, content_type="application/json", headers=headers).status_code, 403)
        first = apply(headers)
        self.assertEqual(first.status_code, 200)
        again = apply(headers)
        self.assertEqual(first["X-Request-ID"], again["X-Request-ID"])
        self.assertEqual(first.json(), again.json())
        self.assertEqual(first["ETag"], '"1"')
        self.assertEqual(apply(headers | {"Idempotency-Key":"example-key-0002"}).status_code, 412)
        body["assets"]["guide"] = "Edited copy"
        self.assertEqual(apply(headers).status_code, 409)
        Membership.objects.filter(site=site,user=user).update(role="viewer")
        self.assertEqual(apply(headers).status_code, 403)
        self.assertEqual((Change.objects.count(), ApiMutation.objects.count()), (1,1))

    def test_engineer_can_edit_placements_but_cannot_change_exposure(self):
        user, site, sensor = fixture(self.client)
        Membership.objects.filter(user=user).update(role="engineer")
        url = f"/api/v1/sensors/{sensor.pk}/deployment/"
        current = self.client.get(url)
        body = current.json()["manifest"]
        headers = {"If-Match": current["ETag"], "Idempotency-Key": "engineer-request"}
        body["listeners"][0]["port"] = 9090
        self.assertEqual(self.client.put(url, body, content_type="application/json", headers=headers).status_code, 403)
        body["listeners"][0]["port"] = 8080
        body["assets"]["private"] = "unapproved"
        self.assertEqual(self.client.put(url, body, content_type="application/json", headers=headers).status_code, 403)
        del body["assets"]["private"]
        self.assertEqual(self.client.put(url, body, content_type="application/json", headers=headers).status_code, 200)

    def test_bounded_site_inventory(self):
        user, site, sensor = fixture(self.client)
        other = Site.objects.create(name="hidden")
        Sensor.objects.create(name="another",site=other,credential="other")
        Sensor.objects.create(name="second",site=site,credential="second")
        url = "/api/v1/sensors/"
        self.assertEqual(self.client.get(url,{"limit":"10000000"}).status_code,400)
        first = self.client.get(url,{"limit":"1"}).json()
        self.assertEqual(first["items"][0]["name"], sensor.pk)
        last = self.client.get(url,{"limit":"1","after":first["next_after"]}).json()
        self.assertEqual(last["items"][0]["name"], "second")
        self.assertIsNone(last["next_after"])
        self.assertEqual(self.client.get(url+"another/deployment/").status_code,404)
