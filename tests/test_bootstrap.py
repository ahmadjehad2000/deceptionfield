import sys
from pathlib import Path
import stat
import tomllib

import pytest

from deceptionfield import bootstrap



def test_init_creates_layout(tmp_path):
    result = bootstrap.init_layout(tmp_path, ["example.test"])
    assert result.created
    manager = tmp_path / "manager"
    for name in ("manager.toml", "manager.key", "pg.pass", "operator.pass"):
        assert (manager / name).is_file()
    assert (tmp_path / "sensor" / "sensor.toml").is_file()
    assert result.operator_password_file == manager / "operator.pass"
    config = tomllib.loads((manager / "manager.toml").read_text())
    assert config["postgres"]["host"] == "postgres"
    assert "example.test" in config["hosts"]


def test_init_writes_the_public_entry_point(tmp_path):
    bootstrap.init_layout(tmp_path, ["df.example.com"], public_url="https://df.example.com", secure_cookies=True)
    config = tomllib.loads((tmp_path / "manager" / "manager.toml").read_text())
    assert (config["public_url"], config["secure_cookies"]) == ("https://df.example.com", True)
    assert "df.example.com" in config["hosts"] and config["postgres"]["host"] == "postgres"
    plain = tmp_path / "plain"
    bootstrap.init_layout(plain, [])
    assert "public_url" not in tomllib.loads((plain / "manager" / "manager.toml").read_text())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_init_creates_layout_with_private_modes(tmp_path):
    result = bootstrap.init_layout(tmp_path, [])
    for path in (result.manager_dir, result.sensor_dir, result.out_dir):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    for name in ("manager.key", "pg.pass", "operator.pass"):
        assert stat.S_IMODE((result.manager_dir / name).stat().st_mode) == 0o600


def test_init_is_noop_when_present(tmp_path):
    bootstrap.init_layout(tmp_path, [])
    key = (tmp_path / "manager" / "manager.key").read_bytes()
    again = bootstrap.init_layout(tmp_path, ["other"])
    assert not again.created
    assert (tmp_path / "manager" / "manager.key").read_bytes() == key


@pytest.mark.django_db(transaction=True)
def test_setup_is_idempotent(tmp_path):
    from deceptionfield.models import Revision, Sensor
    from django.contrib.auth import get_user_model

    (tmp_path / "operator.pass").write_text("s3cret-pass-value\n")
    sample = tmp_path / "workspace.yaml"
    sample.write_text((__import__("pathlib").Path(__file__).parents[1] / "examples" / "workspace.yaml").read_text("utf-8"))
    key = tmp_path / "out" / "sensor.key"
    key.parent.mkdir()
    first = bootstrap.setup(sample=sample, sensor_key_out=key, config_dir=tmp_path)
    assert (first.enrolled, first.user_created, first.applied) == (True, True, True)
    assert key.read_text()
    counts = (Sensor.objects.count(), get_user_model().objects.count(), Revision.objects.count())
    second = bootstrap.setup(sample=sample, sensor_key_out=key, config_dir=tmp_path)
    assert (second.enrolled, second.user_created, second.applied) == (False, False, False)
    assert counts == (Sensor.objects.count(), get_user_model().objects.count(), Revision.objects.count())
    assert get_user_model().objects.get(username="operator").check_password("s3cret-pass-value")


def test_init_recovers_from_partial_layout(tmp_path):
    manager = tmp_path / "manager"
    manager.mkdir()
    (manager / "manager.key").write_text("kept-key")
    result = bootstrap.init_layout(tmp_path, [])
    assert result.created
    assert (manager / "manager.key").read_text() == "kept-key"
    assert (manager / "manager.toml").is_file() and (manager / "pg.pass").is_file()


@pytest.mark.django_db(transaction=True)
def test_setup_without_operator_pass_fails_before_db_changes(tmp_path):
    from deceptionfield.models import Sensor

    with pytest.raises(SystemExit) as exc:
        bootstrap.setup(config_dir=tmp_path)
    assert str(tmp_path / "operator.pass") in str(exc.value) and "init" in str(exc.value)
    assert not Sensor.objects.exists()


def test_init_first_run_writes_no_operator_password(tmp_path):
    result = bootstrap.init_layout(tmp_path, [], operator_password=False)
    assert result.created
    assert not (tmp_path / "manager" / "operator.pass").exists()
    assert (tmp_path / "manager" / "manager.toml").is_file()


@pytest.mark.django_db(transaction=True)
def test_setup_first_run_creates_no_user_and_needs_no_password_file(tmp_path, capsys):
    from deceptionfield.models import OrgMembership, Revision, Sensor
    from django.contrib.auth import get_user_model

    sample = tmp_path / "workspace.yaml"
    sample.write_text((__import__("pathlib").Path(__file__).parents[1] / "examples" / "workspace.yaml").read_text("utf-8"))
    key = tmp_path / "out" / "sensor.key"
    key.parent.mkdir()
    first = bootstrap.setup(sample=sample, sensor_key_out=key, config_dir=tmp_path, first_run=True)
    assert (first.enrolled, first.user_created, first.applied) == (True, False, True)
    assert key.read_text()
    assert not get_user_model().objects.exists()
    assert not OrgMembership.objects.exists()
    assert not (tmp_path / "operator.pass").exists()
    counts = (Sensor.objects.count(), Revision.objects.count())
    second = bootstrap.setup(sample=sample, sensor_key_out=key, config_dir=tmp_path, first_run=True)
    assert (second.enrolled, second.user_created, second.applied) == (False, False, False)
    assert counts == (Sensor.objects.count(), Revision.objects.count())
    assert "pass" not in capsys.readouterr().out.lower()
    # The first client of a new install has trails, like every new one. Setting up again leaves a switch as it is.
    from deceptionfield import tenancy
    from deceptionfield.models import Client
    assert Client.objects.get(pk="default").trails and Client.objects.get(pk="default").trails_since
    tenancy.set_deception(tenancy.SystemActor("test"), "default", trails=False)
    bootstrap.setup(sample=sample, sensor_key_out=key, config_dir=tmp_path, first_run=True)
    assert not Client.objects.get(pk="default").trails



@pytest.mark.django_db(transaction=True)
def test_cli_first_run_prints_no_operator_password_text(tmp_path, capsys, monkeypatch):
    from deceptionfield import cli
    from django.contrib.auth import get_user_model

    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", "unused")  # restored after the test; cli.main sets it
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "init", str(tmp_path), "--first-run"])
    cli.main()
    init_out = capsys.readouterr().out
    assert init_out.startswith("Created") and "operator" not in init_out and "password" not in init_out
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(tmp_path / "manager" / "manager.toml"),
                                      "setup", "--first-run"])
    cli.main()
    setup_out = capsys.readouterr().out
    assert "user_created=False" in setup_out and "password" not in setup_out.lower()
    assert not get_user_model().objects.exists()
    assert not (tmp_path / "manager" / "operator.pass").exists()


def test_fetch_turns_payload_fetching_on_with_a_samples_directory(tmp_path):
    bootstrap.init_layout(tmp_path, [], fetch=True)
    config = tomllib.loads((tmp_path / "manager" / "manager.toml").read_text())
    assert config["fetch"] == {"enabled": True, "egress": "tor"}
    assert (tmp_path / "samples").stat().st_mode & 0o777 == 0o700
    plain = tmp_path / "plain"
    bootstrap.init_layout(plain, [])
    assert "fetch" not in tomllib.loads((plain / "manager" / "manager.toml").read_text())


def test_the_research_profile_points_the_sensor_at_cowrie_and_standard_capture_is_written(tmp_path):
    bootstrap.init_layout(tmp_path, [], ssh=True, capture="standard")
    sensor = tomllib.loads((tmp_path / "sensor" / "sensor.toml").read_text())
    assert (sensor["cowrie_host"], sensor["cowrie_port"], sensor["cowrie_log"]) == ("cowrie", 2222,
                                                                                    "/cowrie-log/cowrie.json")
    assert tomllib.loads((tmp_path / "manager" / "manager.toml").read_text())["capture"] == {"default": "standard"}
    plain = tmp_path / "plain"
    bootstrap.init_layout(plain, [], capture="research")
    assert "capture" not in tomllib.loads((plain / "manager" / "manager.toml").read_text())
    assert "cowrie_host" not in tomllib.loads((plain / "sensor" / "sensor.toml").read_text())
    with pytest.raises(ValueError):
        bootstrap.init_layout(tmp_path / "bad", [], capture="full")


def test_the_research_sample_is_a_valid_plan_with_an_ssh_decoy():
    from deceptionfield.services import parse_manifest
    text = (Path(__file__).resolve().parent.parent / "examples" / "research.yaml").read_text()
    assert [row["protocol"] for row in parse_manifest(text)["listeners"]] == ["http", "ssh"]
