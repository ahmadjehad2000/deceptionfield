"""`deceptionfield demo` (demo.py): one command builds a demo organization whose hits raise every finding rule,
through the paths real hits take, and it refuses a database that is not fresh."""
import pytest

from deceptionfield import demo, packets, rules
from deceptionfield.models import (Client, Finding, Incident, Observation, PacketCapture, PackRun, Sensor,
                                   SourceProfile)

pytestmark = pytest.mark.django_db


def test_the_demo_raises_every_rule_and_runs_only_once(settings, tmp_path):
    settings.CANARY_BASE_URL = "https://df.example"
    settings.PCAP_DIR = tmp_path
    raised = demo.seed()
    assert set(rules.RULES) <= set(raised), set(rules.RULES) - set(raised)
    # Its custom detections fire, its playbook packs run, its agents report health and one capture is kept.
    assert {r for r in raised if r.startswith("custom-")} == {
        "custom-ftp-spray-from-a-listed-source", "custom-redis-rogue-master", "custom-ntlm-from-a-staff-laptop"}
    assert PackRun.objects.filter(dry_run=True).exists() and PackRun.objects.filter(dry_run=False).exists()
    assert Sensor.objects.filter(report__health__capture__state="unavailable").count() == 1
    capture = PacketCapture.objects.get()
    assert capture.packets == 6 and packets.read(capture) is not None
    assert Client.objects.filter(name__endswith="(demo)").count() == 2
    assert Incident.objects.count() >= 10
    assert not Finding.objects.filter(evidence__exception__gt="").exists()
    # One attacker reads a note in a decoy and uses it: the incident says what that is.
    behind = Incident.objects.get(client_id="northwind-dental", source=demo.AGENT)
    assert behind.driver["verdict"] == "very-likely" and behind.severity in ("high", "critical")
    assert {s["kind"] for s in behind.driver["signs"]} == {"understood", "pace", "weak"}
    assert Incident.objects.filter(driver__verdict__in=("likely", "very-likely")).count() == 1
    from deceptionfield import trails
    assert trails.shown(Client.objects.get(pk="northwind-dental"))
    # Every source has a profile, made up offline: the demo downloads nothing.
    profiles = {row.ip: row.profile for row in SourceProfile.objects.all()}
    assert set(profiles) == set(Observation.objects.values_list("peer", flat=True))
    assert profiles["198.51.100.77"]["listed"] and profiles["198.51.100.40"]["category"] == "tor-exit"
    assert not profiles["198.51.100.40"]["listed"]
    # The newer screens have something to show: a session to replay, a campaign across both clients, a worked
    # incident, an expected source, health history and a blocklist.
    from deceptionfield import campaigns, evidence, feeds
    from deceptionfield.models import Blocklist, ExpectedSource, HealthEvent, IncidentNote
    played = Finding.objects.filter(evidence__listener="shell").first()
    assert played and evidence.asciicast(played).count("\n") > 10
    found = campaigns.find()["campaigns"]
    assert any(len(c["clients"]) == 2 and len(c["sources"]) >= 2 for c in found)
    assert IncidentNote.objects.filter(kind="note").exists() and ExpectedSource.objects.exists()
    assert HealthEvent.objects.count() >= 3 and Blocklist.objects.filter(slug="edge-firewall").exists()
    assert feeds.render(feeds.addresses(), "txt", "edge-firewall")[0].startswith("# Deceptionfield blocklist")
    with pytest.raises(ValueError, match="fresh install"):
        demo.seed()
