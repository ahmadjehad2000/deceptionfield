"""`deceptionfield demo` (demo.py): one command builds a demo organization whose hits raise every finding rule,
through the paths real hits take, and it refuses a database that is not fresh."""
import pytest

from deceptionfield import demo, rules
from deceptionfield.models import Client, Finding, Incident, Observation, SourceProfile

pytestmark = pytest.mark.django_db


def test_the_demo_raises_every_rule_and_runs_only_once(settings):
    settings.CANARY_BASE_URL = "https://df.example"
    raised = demo.seed()
    assert set(raised) == set(rules.RULES), set(rules.RULES) - set(raised)
    assert Client.objects.filter(name__endswith="(demo)").count() == 2
    assert Incident.objects.count() >= 10
    assert not Finding.objects.filter(evidence__exception__gt="").exists()
    # Every source has a profile, made up offline: the demo downloads nothing.
    profiles = {row.ip: row.profile for row in SourceProfile.objects.all()}
    assert set(profiles) == set(Observation.objects.values_list("peer", flat=True))
    assert profiles["198.51.100.77"]["listed"] and profiles["198.51.100.40"]["category"] == "tor-exit"
    assert not profiles["198.51.100.40"]["listed"]
    with pytest.raises(ValueError, match="fresh install"):
        demo.seed()
