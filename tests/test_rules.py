"""The rule table: every finding rule's text, severity and ATT&CK techniques."""
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from django.db import IntegrityError, transaction

from deceptionfield import rules, services, tripwires
from deceptionfield.bootstrap import ensure_default_client
from deceptionfield.models import Finding, Observation, Revision, Sensor, Site
from deceptionfield.policy import finding_rule

# services.FINDINGS as it stood before 3A: the finding text must not change.
PRE_3A_FINDINGS = {
    "restricted-retrieval": ("Restricted reference retrieved",
                             "The listener served an object placed for a restricted audience. "
                             "No matching automation exception was active."),
    "expired-reference": ("Expired reference requested",
                          "The listener declined the request after the placement expired."),
    "restricted-file-opened": ("Restricted decoy file opened",
                               "A process on the host opened a decoy file placed for a restricted audience. "
                               "No matching automation exception was active."),
    "decoy-drift": ("Decoy file changed",
                    "A decoy file was modified, renamed or deleted on the host. The agent restores it."),
    "canary-token-triggered": ("Canary token triggered",
                               "Someone followed or resolved a canary token planted outside the decoy fleet. "
                               "The token's label says where it was planted."),
}


def test_every_rule_is_complete():
    for slug, rule in rules.RULES.items():
        assert rule.slug == slug
        assert rule.severity in rules.SEVERITIES
        assert rule.attack and all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in rule.attack), slug
        assert rule.title and rule.why
        assert rule.group_by in ("peer", "host")
        # A rule about an AI agent also names MITRE ATLAS techniques.
        assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", ref) for ref in rule.references), slug
        assert bool(rule.references) == slug.startswith("ai-"), slug


def test_rule_values():
    assert {s: (r.severity, r.attack, r.group_by) for s, r in rules.RULES.items()} == {
        "restricted-retrieval": ("high", ("T1083", "T1213"), "peer"),
        "expired-reference": ("medium", ("T1213",), "peer"),
        "restricted-file-opened": ("high", ("T1083", "T1005", "T1552.001"), "host"),
        "decoy-drift": ("critical", ("T1565.001", "T1070.004", "T1486"), "host"),
        "decoy-credential-tried": ("high", ("T1110", "T1078"), "peer"),
        "decoy-service-data": ("low", ("T1046",), "peer"),
        "decoy-lateral-movement": ("critical", ("T1021.002", "T1021.001", "T1550.002"), "peer"),
        "decoy-exploit-attempt": ("critical", ("T1190", "T1210"), "peer"),
        "password-spray-detected": ("high", ("T1110.003",), "peer"),
        "breadcrumb-followed": ("critical", ("T1552.001", "T1021"), "peer"),
        "payload-retrieved": ("high", ("T1105",), "peer"),
        "name-poisoning-detected": ("high", ("T1557.001",), "peer"),
        "web-decoy-route-hit": ("medium", ("T1595.003",), "peer"),
        "web-honey-cookie-tampered": ("high", ("T1190",), "peer"),
        "web-honey-field-filled": ("low", ("T1595",), "peer"),
        "decoy-host-contacted": ("medium", ("T1046", "T1018"), "peer"),
        "printer-probed": ("medium", ("T1120", "T1046"), "peer"),
        "medical-device-probed": ("high", ("T1046", "T1213"), "peer"),
        "ai-api-prompt-captured": ("medium", ("T1496",), "peer"),
        "kube-api-probed": ("medium", ("T1613",), "peer"),
        "doc-token-opened": ("high", ("T1213", "T1005"), "peer"),
        "k8s-honey-credential-used": ("critical", ("T1552.007", "T1078"), "peer"),
        "email-token-received": ("medium", ("T1114", "T1589.002"), "peer"),
        "canary-token-triggered": ("high", ("T1552", "T1213"), "peer"),
        "cloud-key-used": ("critical", ("T1552.001", "T1078.004"), "peer"),
        "cloud-bait-read": ("critical", ("T1555.006", "T1530"), "peer"),
        "honey-identity-signin": ("high", ("T1078", "T1110"), "peer"),
        "kerberoast-lure": ("high", ("T1558.003",), "peer"),
        "ai-tool-enumerated": ("low", ("T1046",), "peer"),
        "ai-decoy-tool-called": ("critical", ("T1213", "T1552"), "peer"),
        "ai-honey-key-used": ("high", ("T1552.001", "T1078"), "peer"),
        "ai-canary-followed": ("medium", ("T1213",), "peer"),
        "ai-agent-card-read": ("low", ("T1046",), "peer"),
        "ai-agent-task-sent": ("high", ("T1021",), "peer"),
    }
    assert rules.SEVERITIES == ("low", "medium", "high", "critical")


def test_finding_text_unchanged():
    assert {s: (r.title, r.why) for s, r in rules.RULES.items() if s in PRE_3A_FINDINGS} == PRE_3A_FINDINGS


def test_policy_rules_are_defined():
    outcomes = set().union(*services.OUTCOMES.values()) | {"triggered", "key-used", "signed-in", "ticket-requested"}
    ai = {outcome for kind in tripwires.AI_KINDS for outcome in tripwires.OUTCOMES[kind]}
    assert all(finding_rule(outcome, "", "").startswith("ai-") for outcome in ai)  # Each has a rule of its own.
    outcomes |= ai
    for outcome in outcomes:
        for audience in ("", "public", "restricted"):
            for exception in ("", "x"):
                slug = finding_rule(outcome, audience, exception)
                assert slug == "" or slug in rules.RULES, (outcome, audience, exception, slug)


def test_highest():
    assert rules.highest(["low", "high", "medium"]) == "high"
    assert rules.highest(["critical"]) == "critical"
    assert [rules.rank(s) for s in rules.SEVERITIES] == [0, 1, 2, 3]
    with pytest.raises(ValueError):
        rules.highest([])


def test_windows():
    assert rules.JOIN_WINDOW == timedelta(hours=6)
    assert rules.REOPEN_WINDOW == timedelta(hours=24)


def test_finding_for_sets_severity():
    finding = services.finding_for(Observation(outcome="drifted", audience="", exception=""))
    rule = rules.RULES["decoy-drift"]
    assert (finding.rule, finding.title, finding.reason, finding.severity) == (
        "decoy-drift", rule.title, rule.why, "critical")
    finding = services.finding_for(Observation(outcome="expired", audience="public", exception=""))
    assert (finding.rule, finding.severity) == ("expired-reference", "medium")
    assert services.finding_for(Observation(outcome="missing", audience="", exception="")) is None


@pytest.mark.django_db
def test_finding_severity_constraint():
    site = Site.objects.create(name="north", client=ensure_default_client())
    sensor = Sensor.objects.create(site=site, name="build", credential="c" * 64)
    rev = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=rev,
                                     observed=datetime.now(timezone.utc), listener="ssh", peer="10.0.0.1",
                                     action="deny", outcome="blocked")
    [finding] = services.record_findings(site, [Finding(evidence=obs, title="t", reason="r",
                                                        rule="restricted-retrieval", severity="high")])
    with pytest.raises(IntegrityError), transaction.atomic():
        Finding.objects.filter(pk=finding.pk).update(severity="urgent")
