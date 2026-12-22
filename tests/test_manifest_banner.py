"""A manifest a person writes (services.parse_manifest): what a banner may say."""
import pytest

from deceptionfield import services

MANIFEST = """
schema_version: 1
site: s
sensor: x
assets: {{}}
listeners:
  - {{id: decoy, protocol: {protocol}, port: 3306, banner: "{banner}"}}
placements: []
"""


@pytest.mark.parametrize("protocol,banner", [
    ("mysql", "8.4.3"), ("mysql", "10.11.6-MariaDB-0+deb12u1"), ("mysql", ""), ("hl7", "LAB|MAIN"), ("hl7", ""),
    ("smb", "CORP\\\\FS01")])
def test_a_banner_of_the_right_form_is_taken(protocol, banner):
    listener = services.parse_manifest(MANIFEST.format(protocol=protocol, banner=banner))["listeners"][0]
    assert listener["protocol"] == protocol


@pytest.mark.parametrize("protocol,banner,says", [
    ("mysql", "MySQL 8", "the server's version, such as 8.4.3"), ("hl7", "LAB", "such as LAB|MAIN")])
def test_a_banner_the_agent_would_ignore_is_refused_when_it_is_written(protocol, banner, says):
    with pytest.raises(ValueError) as refused:
        services.parse_manifest(MANIFEST.format(protocol=protocol, banner=banner))
    assert says in str(refused.value)
    # A stored one is not: the agent ignores it, and refusing it would stop the sensor's events.
    import yaml
    assert services.validate_manifest(yaml.safe_load(MANIFEST.format(protocol=protocol, banner=banner)))
