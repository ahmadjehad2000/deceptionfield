from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from deceptionfield.policy import finding_rule, matched_exception


def test_restricted_served_is_a_finding():
    assert finding_rule("served", "restricted", "") == "restricted-retrieval"


def test_expired_is_a_finding():
    assert finding_rule("expired", "public", "") == "expired-reference"


def test_exception_suppresses_finding():
    assert finding_rule("served", "restricted", "drill") == ""


def test_triggered_is_the_canary_rule():
    assert finding_rule("triggered", "", "") == "canary-token-triggered"
    assert finding_rule("triggered", "", "drill") == "canary-token-triggered"  # No exception covers a token.


def test_public_served_is_not_a_finding():
    assert finding_rule("served", "public", "") == ""


START = datetime(2026, 1, 1, tzinfo=timezone.utc)
EXPIRES = START + timedelta(hours=1)
RULE = SimpleNamespace(placement="inventory", peer=__import__("ipaddress").ip_address("10.0.0.5"),
                       start=START, expires=EXPIRES, reason="scheduled scanner")


def test_exception_matches_inside_window():
    assert matched_exception([RULE], "inventory", "10.0.0.5", "direct", START) == "scheduled scanner"


def test_exception_does_not_match_at_expiry():
    assert matched_exception([RULE], "inventory", "10.0.0.5", "direct", EXPIRES) == ""


def test_exception_ignored_behind_relay():
    assert matched_exception([RULE], "inventory", "10.0.0.5", "relay", START) == ""
