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
    assert finding_rule("triggered", "", "expected source 3") == ""  # An address the client marked as expected.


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


def test_a_scheduled_scanner_is_covered_where_it_reaches_no_placement():
    """A sign-in tried on another path and data sent to a TCP decoy have no placement to name."""
    assert matched_exception([RULE], None, "10.0.0.5", "direct", START) == "scheduled scanner"
    assert matched_exception([RULE], "", "10.0.0.5", None, START) == "scheduled scanner"
    assert matched_exception([RULE], None, "10.0.0.6", "direct", START) == ""  # Another address.
    assert matched_exception([RULE], None, "10.0.0.5", "direct", EXPIRES) == ""  # Outside its time.
    assert matched_exception([RULE], "other", "10.0.0.5", "direct", START) == ""  # Another placement keeps its own.
    preview = SimpleNamespace(**{**vars(RULE), "reason": "known preview"})
    assert matched_exception([preview], None, "10.0.0.5", "direct", START) == ""  # A preview service signs in nowhere.
