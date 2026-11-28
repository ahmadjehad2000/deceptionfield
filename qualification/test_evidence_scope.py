from django.test import TestCase
from django.urls import reverse

from deceptionfield.models import Membership, Site
from qualification.shift_removal import seed


class EvidenceScopeTests(TestCase):
    def test_each_role_loses_all_evidence_paths_when_site_membership_is_removed(self):
        user, sensor, finding = seed(self.client)
        evidence = finding.evidence
        paths = [
            reverse("api-deployment", args=[sensor.pk]), reverse("api-listening", args=[sensor.pk]),
            reverse("api-observation", args=[sensor.pk, evidence.event_id]),
            reverse("observation", args=[evidence.pk]), reverse("soc-case", args=[finding.pk]),
            reverse("packet", args=[finding.pk]),
        ]
        other = Membership.objects.create(site=Site.objects.create(name="elsewhere"), user=user, role="operator")
        for role in ("viewer", "analyst", "engineer", "operator"):
            with self.subTest(role=role):
                Membership.objects.update_or_create(site=sensor.site, user=user, defaults={"role": role})
                for path in paths:
                    with self.subTest(path=path):
                        self.assertEqual(self.client.get(path).status_code, 200)
                Membership.objects.filter(site=sensor.site, user=user).delete()
                other.role = role
                other.save(update_fields=["role"])
                for path in paths:
                    with self.subTest(path=path):
                        self.assertEqual(self.client.get(path).status_code, 404)
                self.assertEqual(self.client.get(reverse("api-sensors")).json()["items"], [])
