from unittest.mock import patch

from django.test import TestCase

from deceptionfield import services
from deceptionfield.models import Change, Sensor, Site


class GroupPlanTests(TestCase):
    def setUp(self):
        site = Site.objects.create(name="north")
        self.manifest = {"site": "north", "sensor": "template", "placements": [], "assets": {}, "listeners": []}
        self.a = Sensor.objects.create(name="a", site=site, group="pilot", credential="a")
        self.b = Sensor.objects.create(name="b", site=site, group="pilot", credential="b")
        Sensor.objects.create(name="c", site=Site.objects.create(name="south"), group="pilot", credential="c")

    def run_stage(self, **options):
        return services.stage_group("pilot", self.manifest, "release-test", **options)

    def test_exact_targets_and_manifest_are_required(self):
        initial = self.run_stage(preview=True)
        self.assertEqual([r["sensor"] for r in initial["targets"]], ["a", "b"])
        self.assertFalse(Change.objects.exists())
        Sensor.objects.filter(pk="b").update(group="other")
        with self.assertRaisesRegex(ValueError, "Preview again"):
            self.run_stage(expected_plan=initial["plan_sha256"])
        reviewed = self.run_stage(preview=True)
        self.manifest["assets"]["data"] = "synthetic"
        with self.assertRaisesRegex(ValueError, "Preview again"):
            self.run_stage(expected_plan=reviewed["plan_sha256"])
        self.assertFalse(Change.objects.exists())
        final = self.run_stage(preview=True)
        self.run_stage(expected_plan=final["plan_sha256"])
        self.assertEqual(list(Change.objects.values_list("sensor_id", flat=True)), ["a"])
        with self.assertRaisesRegex(ValueError, "Preview again"):
            self.run_stage(expected_plan=final["plan_sha256"])

    def test_late_failure_rolls_back_the_entire_group(self):
        original = services.change
        def fail_second(name, *args, **kwargs):
            if name == "b":
                raise ValueError("second sensor unavailable")
            return original(name, *args, **kwargs)
        with patch.object(services, "change", side_effect=fail_second):
            with self.assertRaisesRegex(ValueError, "second sensor"):
                self.run_stage()
        self.assertFalse(Change.objects.exists())
        self.assertFalse(Sensor.objects.exclude(desired=None).exists())
