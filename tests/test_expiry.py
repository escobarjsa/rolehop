"""The session is about to end: `rolehop status` says so, and the hook tells the agent once, before anything fails."""

from __future__ import annotations

import datetime as dt
import json

import pytest

from rolehop import cli, config, hooks, portal, session


def ago(**kw) -> str:
    return (dt.datetime.now(dt.UTC) - dt.timedelta(**kw)).isoformat()


def succeed(capsys, command="AWS_PROFILE=acme-prod-admin aws s3 ls", **extra) -> str:
    capsys.readouterr()
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": command},
               "tool_response": {"stdout": "ok", "stderr": ""}, **extra}
    assert hooks.post_tool("claude", json.dumps(payload)) == 0
    return capsys.readouterr().out


def test_hook_warns_once_before_the_session_ends(sample, capsys):
    session.write_state("acme", last_login=ago(hours=7, minutes=40), session_hours=8)
    out = json.loads(succeed(capsys))["hookSpecificOutput"]["additionalContext"]
    assert "'acme'" in out and "rolehop login acme --force" in out and ("19 minutes" in out or "20 minutes" in out)
    assert succeed(capsys) == ""                       # only once per login
    session.write_state("acme", last_login=ago(hours=7, minutes=45))
    assert "rolehop login acme --force" in succeed(capsys)   # a later login warns again


@pytest.mark.parametrize("state", [
    {"session_hours": 8, "last_login": "LATER"},                 # plenty of time left
    {"session_hours": 8, "last_login": "PAST"},                  # the estimate is over and AWS still answers: it was wrong
    {"last_login": "SOON"},                                      # login recorded by an older version
    {"session_hours": "x", "last_login": "SOON"},
    {"session_hours": 8, "last_login": "not a date"},
    {"session_hours": 8},
])
def test_hook_does_not_warn_without_a_reason(sample, capsys, state):
    when = {"LATER": ago(hours=1), "PAST": ago(hours=9), "SOON": ago(hours=7, minutes=45)}
    session.write_state("acme", **{k: when.get(v, v) if isinstance(v, str) else v for k, v in state.items()})
    assert succeed(capsys) == ""


def test_hook_warns_only_about_the_organization_in_use(sample, capsys):
    session.write_state("acme", last_login=ago(hours=7, minutes=45), session_hours=8)
    assert succeed(capsys, "AWS_PROFILE=other-prod-admin aws s3 ls") == ""
    assert succeed(capsys, "ls") == "" and succeed(capsys, "python x.py") == ""


def test_hook_clears_the_mark_and_warns_in_the_same_run(sample, capsys):
    session.write_state("acme", last_login=ago(hours=7, minutes=45), session_hours=8, blocked=True, blocked_at="2026-01-01")
    assert "rolehop login acme --force" in succeed(capsys)
    assert session.read_state("acme")["blocked"] is False


def test_login_records_what_the_hook_needs(sample, monkeypatch):
    import subprocess
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/aws")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, "{}", ""))
    session.write_state("acme", blocked=True, blocked_at="2026-01-01")
    assert cli.main(["login", "acme", "--force"]) == 0
    st = session.read_state("acme")
    assert st["session_hours"] == 8 and st["last_login"] and st["blocked"] is False and st["blocked_at"] is None
    session.write_state("acme", session_hours=None)
    assert portal.login_for_discovery(config.load_orgs()[0])
    assert session.read_state("acme")["session_hours"] == 8


@pytest.mark.parametrize("left, kind", [(200, "ok"), (31, "ok"), (30, "warn"), (5, "warn"), (None, "ok")])
def test_status_warns_before_the_session_ends(left, kind):
    got, detail, fix, _group = cli.status_line({"org": "acme", "ok": True, "account": "1", "estimated_left_min": left})
    assert got == kind and ("rolehop login acme --force" in fix) == (kind == "warn")
    assert ("ends soon" in detail) == (kind == "warn")


def test_status_still_succeeds_when_the_session_ends_soon(sample, monkeypatch, capsys):
    monkeypatch.setattr(session, "check_org", lambda org: {"org": "acme", "ok": True, "account": "1", "estimated_left_min": 10})
    assert cli.main(["status"]) == 0
    assert "→ to renew it now, run: rolehop login acme --force" in capsys.readouterr().out
