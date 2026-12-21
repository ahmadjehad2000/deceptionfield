"""The command line with bad input: one `error:` line and a non-zero exit, never a traceback (OPS-001…OPS-152)."""
import sys

import pytest

from deceptionfield import cli
from deceptionfield.models import Client, Site

pytestmark = pytest.mark.django_db


def run(monkeypatch, config, *argv):
    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(config))
    monkeypatch.delenv("DF_DEBUG", raising=False)
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(config), *argv])
    cli.main()


def refused(monkeypatch, capsys, config, *argv, code=1):
    capsys.readouterr()
    with pytest.raises(SystemExit) as stopped:
        run(monkeypatch, config, *argv)
    err = capsys.readouterr().err
    assert stopped.value.code == code, err
    assert err.startswith("error:") and "Traceback" not in err, err
    return err


BAD = [
    # (argv, a fragment of the error line)
    (("quota", "nosuch-site", "10"), "Unknown site: nosuch-site"),  # OPS-014
    (("retention", "north", "0"), "at least one day"),  # OPS-021
    (("retention", "north", "-1"), "at least one day"),
    (("retention", "nosuch", "30"), "Unknown site: nosuch"),
    (("retention", "north", "99999999"), "at most 36500"),
    (("client", "create", "zz-u", "--name", ""), "needs a name"),  # OPS-007
    (("client", "create", "zz-u", "--name", "   "), "needs a name"),
    (("client", "quota", "default", "0"), "at least 1"),  # OPS-013
    (("client", "archive", "nosuch"), "nosuch"),
    (("research", "export", "--client", "nosuch"), "Unknown client: nosuch"),  # OPS-150
    (("research", "export", "--since", "notadate"), "YYYY-MM-DD"),
    (("usage", "export", "--from", "2026-01", "--to", "2026-02", "--out", "/nonexistent/u.csv"), "/nonexistent"),
    (("verify", "dest", "build", "x"), ""),  # OPS-152: not a UUID, no such delivery
    (("status", "nosuch"), "no such sensor"),
    (("rollback", "nosuch", "1"), ""),
    (("validate", "/nonexistent/manifest.yaml"), "No such file"),
    (("legacy-import", "/nonexistent/copy.db", "north", "src"), ""),
    (("report", "--client", "nosuch", "--month", "2026-01"), "Unknown client"),
    (("mfa-reset", "nobody"), "no account named nobody"),
]


@pytest.mark.parametrize("argv,fragment", BAD, ids=[" ".join(argv) for argv, _ in BAD])
def test_bad_input_is_one_error_line(monkeypatch, capsys, df_config, site_with_sensor, argv, fragment):
    err = refused(monkeypatch, capsys, df_config, *argv)
    assert fragment in err
    assert len(err.strip().splitlines()) == 1, err


def test_debug_shows_the_traceback(monkeypatch, df_config, site_with_sensor):
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(df_config), "quota", "nosuch", "10"])
    monkeypatch.setenv("DF_DEBUG", "1")
    with pytest.raises(ValueError, match="Unknown site"):
        cli.main()


@pytest.mark.parametrize("make", ["missing", "folder", "toml"])
def test_a_bad_config_is_named(monkeypatch, capsys, tmp_path, make):  # OPS-029
    config = tmp_path / "manager.toml"
    if make == "folder":
        config.mkdir()
    elif make == "toml":
        config.write_text("[broken\n", "utf-8")
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(config), "check"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    err = capsys.readouterr().err
    assert stopped.value.code == 2 and err.startswith(f"error: cannot read config {config}") and "Traceback" not in err


def test_an_existing_key_file_is_not_overwritten(monkeypatch, capsys, df_config, tmp_path, site_with_sensor):
    out = tmp_path / "exists.tok"
    out.write_text("keep", "ascii")
    err = refused(monkeypatch, capsys, df_config, "issue-token", "--out", str(out))  # OPS-152
    assert "File exists" in err and out.read_text("ascii") == "keep"


def test_a_failed_rotate_leaves_no_key_file(monkeypatch, capsys, df_config, tmp_path, site_with_sensor):
    out = tmp_path / "new.key"
    refused(monkeypatch, capsys, df_config, "rotate", "nosuch", "--out", str(out))
    assert not out.exists()


def test_changes_say_what_they_did(monkeypatch, capsys, df_config, site_with_sensor):  # OPS-004
    said = []
    for argv in (("client", "create", "zz-test", "--name", "  ZZ Test "), ("site", "create", "zz-test", "zz-site"),
                 ("client", "quota", "zz-test", "5"), ("quota", "north", "100"), ("client", "archive", "zz-test"),
                 ("client", "unarchive", "zz-test")):
        run(monkeypatch, df_config, *argv)
        said.append(capsys.readouterr().out.strip())
    assert said == ["Created client zz-test", "Created site zz-site for client zz-test",
                    "Client zz-test: at most 5 retained observations", "Site north: at most 100 retained observations",
                    "Archived client zz-test; `client unarchive zz-test` brings it back", "Unarchived client zz-test"]
    assert Client.objects.get(pk="zz-test").name == "ZZ Test"  # Stripped (OPS-007).
    assert Site.objects.get(pk="north").quota == 100


def test_archiving_default_warns(monkeypatch, capsys, df_config, site_with_sensor):  # OPS-011
    run(monkeypatch, df_config, "client", "create", "other", "--name", "Other")
    capsys.readouterr()
    run(monkeypatch, df_config, "client", "archive", "default")
    assert "warning: default is the client the install was created with" in capsys.readouterr().err


def test_every_command_has_help(capsys):  # OPS-001
    parser = cli._parser()
    import argparse

    def walk(parser):
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for choice in action._choices_actions:
                    assert choice.help, choice.dest
                for sub in action.choices.values():
                    walk(sub)
    walk(parser)


def test_detections_validate_reports_a_file_that_is_not_utf8(capsys, tmp_path, monkeypatch):  # OPS-034
    (tmp_path / "a.yaml").write_bytes(b"\x00\xff\xfe")
    (tmp_path / "b.yaml").write_text("id: [\n", "utf-8")
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "detections", "validate", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    captured = capsys.readouterr()
    assert stopped.value.code == 1 and "Traceback" not in captured.err
    assert "a.yaml:1: not UTF-8 text" in captured.err and "b.yaml" in captured.err
    assert "0 of 2 detections valid" in captured.out


def test_worker_once_runs_the_minute_jobs(monkeypatch, capsys, df_config, site_with_sensor):  # OPS-038
    from deceptionfield import export
    ran = []
    monkeypatch.setattr(export, "minute", lambda now: ran.append(now))
    run(monkeypatch, df_config, "worker", "--once")
    assert len(ran) == 1 and "One pass done" in capsys.readouterr().out


def test_check_reports_deployment_problems(monkeypatch, capsys, df_config, site_with_sensor):  # OPS-031
    from deceptionfield import deploycheck
    run(monkeypatch, df_config, "check")
    assert "no problems" in capsys.readouterr().out
    monkeypatch.setattr(deploycheck, "_migrations", lambda: ["migrations: 1 not applied (core.9999_x)"])
    with pytest.raises(SystemExit) as stopped:
        run(monkeypatch, df_config, "check")
    assert stopped.value.code == 1 and "problem: migrations: 1 not applied" in capsys.readouterr().err


def test_check_names_a_bad_destination_profile(settings, tmp_path):
    from deceptionfield import config, deploycheck
    settings.CONFIG = {**settings.CONFIG, "destination_profiles": {
        "hook": {"type": "webhook", "url": "https://hooks.example.com/x", "secret_file": "missing.secret"},
        "bad": {"type": "webhook"},
        "files": {"type": "ndjson", "path": "nofolder/events.ndjson"},
    }}
    config.forget()
    found = deploycheck._profiles()
    assert any(line.startswith("destination_profiles.bad: Invalid profile") for line in found), found
    assert any(line.startswith("destination_profiles.hook.secret_file: cannot read the file") for line in found), found
    assert any(line.startswith("destination_profiles.files.path: no such folder") for line in found), found
    assert not any("hooks.example.com" in line for line in found)  # Never a value.
