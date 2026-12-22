"""The Docker sensor's `ca_file`: a private authority for the manager's certificate (the MSSP ledger's #15)."""
import ssl
from pathlib import Path
from types import SimpleNamespace

import pytest

from deceptionfield import sensor


def trust(base, **config):
    engine = next(value for value in vars(sensor).values() if isinstance(value, type) and hasattr(value, "trust"))
    return engine.trust(SimpleNamespace(base=Path(base), config=config))


def test_without_one_the_public_authorities_decide(tmp_path):
    assert trust(tmp_path) is True


def test_a_private_authority_is_added_to_them(tmp_path):
    import certifi
    pem = Path(certifi.where()).read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    (tmp_path / "ca.pem").write_text(pem[pem.index("-----BEGIN"):])
    context = trust(tmp_path, ca_file="ca.pem")
    assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_a_missing_or_wrong_file_stops_the_sensor_rather_than_trusting_less(tmp_path):
    with pytest.raises(OSError):
        trust(tmp_path, ca_file="none.pem")
    (tmp_path / "bad.pem").write_text("nothing")
    with pytest.raises(ssl.SSLError):
        trust(tmp_path, ca_file="bad.pem")
