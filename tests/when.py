"""The day the tests' sample hits are from. A fixed date works until the features that look back 30 or 90 days no longer
reach it: on 1 January 2027 five tests failed with nothing changed."""
from datetime import datetime, timedelta, timezone

RECENT = (datetime.now(timezone.utc) - timedelta(days=10)).replace(hour=12, minute=0, second=0, microsecond=0)
