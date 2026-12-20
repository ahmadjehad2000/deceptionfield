"""Source enrichment from open data only (docs/enrichment.md).

The enrich worker (`deceptionfield enrich-worker`, worker.py) downloads DB-IP Lite (CC BY 4.0) and IPtoASN (PDDL)
into [enrich] data_dir, and the open blocklist feeds of feeds.FEEDS, then profiles every source address the
decoys saw (profile.build) into a SourceProfile row. Every lookup is local: no source address is ever sent to a
third party. Reverse DNS is the one lookup that reaches out, and only through Tor (fetcher.ptr), because the
name server that answers it is often the attacker's own.
"""
