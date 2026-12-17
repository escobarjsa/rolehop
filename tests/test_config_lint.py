"""Mistakes in orgs.toml that are not errors (unknown keys, a default_role nobody has) are reported, never dropped."""

from __future__ import annotations

import datetime as dt
import json
import tomllib

import pytest
from conftest import SAMPLE

from rolehop import agents, config

TYPOS = SAMPLE.replace('default_role = "admin"', 'default_role = "admn"\nportal_sesion_hours = 12').replace(
    'id = "222222222222"', 'id = "222222222222"\nregoin = "eu-west-1"')


def test_a_correct_file_has_no_warnings(sample):
    assert config.lint(config.load_orgs()) == []


def test_the_documented_example_has_no_warnings(env):
    from importlib import resources
    _, p = env
    p.orgs.write_text(resources.files("rolehop").joinpath("data/orgs.example.toml").read_text(encoding="utf-8"))
    assert config.lint(config.load_orgs()) == []


def test_sync_warns_about_typos_and_still_works(env, capsys):
    cli, p = env
    p.orgs.write_text(TYPOS)
    assert cli.main(["sync"]) == 0
    err = capsys.readouterr().err
    assert "portal_sesion_hours" in err and "portal_session_hours" in err
    assert "regoin" in err and "Did you mean: region?" in err
    assert "admn" in err and "Did you mean: admin?" in err
    assert "[profile acme-prod-admin]" in p.aws.read_text()


def test_warns_about_unknown_top_level_tables(env, capsys):
    cli, p = env
    p.orgs.write_text(SAMPLE + '\n[[orgs]]\nname = "lost"\n')
    assert cli.main(["sync"]) == 0
    err = capsys.readouterr().err
    assert "orgs" in err and "Did you mean: org?" in err


def test_default_role_may_be_the_permission_set_key(env):
    """A role without an alias is used by its slug, as in the profile name."""
    _, p = env
    p.orgs.write_text(SAMPLE.replace('default_role = "admin"', 'default_role = "billing-admin"')
                      .replace('roles = ["admin"]', 'roles = ["Billing-Admin"]'))
    assert config.lint(config.load_orgs()) == []


def test_doctor_reports_typos(env, capsys, monkeypatch):
    cli, p = env
    monkeypatch.setattr(agents.shutil, "which", lambda name: None)
    p.orgs.write_text(TYPOS)
    cli.main(["doctor", "--json"])
    checks = json.loads(capsys.readouterr().out)
    checks = checks["checks"] if isinstance(checks, dict) else checks
    found = [c for c in checks if c["name"] == "orgs.toml" and c["status"] == "warn"]
    assert len(found) == 3 and any("regoin" in c["detail"] for c in found)


@pytest.mark.parametrize("value", [True, 7, 1.5, 'quote " and \\ and ñ and 😀 and \x7f', ["a", 1], {"a b": [1, {"c": False}]},
                                   dt.date(2026, 1, 2), dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)])
def test_rewriting_keeps_unknown_keys(sample, value):
    orgs = config.load_orgs()
    orgs[0]["owner"] = value
    orgs[0]["accounts"][0]["note"] = value
    again = tomllib.loads(config.toml_dump(orgs))["org"][0]
    assert again["owner"] == value and again["accounts"][0]["note"] == value


def test_rewriting_does_not_quote_simple_keys(sample):
    orgs = config.load_orgs()
    orgs[0]["cost_center"] = 7
    assert "\ncost_center = 7\n" in config.toml_dump(orgs)
