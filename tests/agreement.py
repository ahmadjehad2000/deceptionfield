"""The agreement rules between an incident and its findings, shared by the incident and migration tests.

Works on the live models and on a migration's historical ones (it uses only fields and relation names).
"""
SEVERITIES = ("low", "medium", "high", "critical")


def assert_agrees(incident):
    """After any move or attach:
    - a resolved incident has only resolved findings, with its resolution;
    - an acknowledged one has acknowledged findings plus open ones that joined after the acknowledge;
    - an open one has only open findings, except findings acknowledged before incidents existed (earlier reviews kept
      by the 0028 backfill): an incident that has never moved may hold those, acknowledged before it was created.
    Its severity is its findings' highest; `opened` and `last_seen` bound their observation times."""
    incident.refresh_from_db()
    findings = list(incident.findings.select_related("evidence"))
    assert findings, "an incident always has findings"
    states = {f.disposition for f in findings}
    if incident.state == "resolved":
        assert states == {"resolved"}, states
        assert {f.resolution for f in findings} == {incident.resolution}
    elif incident.state == "acknowledged":
        assert states <= {"acknowledged", "open"}, states
        for finding in findings:
            if finding.disposition == "open":
                assert finding.evidence.ingested >= incident.acknowledged_at  # Joined after the acknowledge.
    else:
        assert states <= {"open", "acknowledged"}, states
        if "acknowledged" in states:
            assert not incident.moves.exists(), "only a never-moved incident keeps pre-incident acknowledgements"
            for finding in findings:
                if finding.disposition == "acknowledged":
                    assert all(at < incident.created for at in finding.review_set.values_list("at", flat=True))
    assert incident.severity == max((f.severity for f in findings), key=SEVERITIES.index)
    observed = [f.evidence.observed for f in findings]
    assert incident.opened <= min(observed) and incident.last_seen >= max(observed)
    return incident
