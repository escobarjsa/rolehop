"""CLI commands, session probing, the access portal client, runner, hooks, doctor, completion and debug output.

External programs (`aws`, `direnv`, `herdr`) are replaced with fakes; nothing touches the network or the real HOME.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import urllib.error

import pytest
from test_wizard_discover import Portal, portal  # noqa: F401  (reused fixture)

from conftest import SAMPLE
from rolehop import agents, cli, completion, config, doctor, errors, hooks, paths, runner, session, ui
from rolehop import portal as portal_api


def completed(rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


@pytest.fixture
def no_agents(monkeypatch):
    """No AI agent binaries on PATH (the temporary HOME has no agent folders either)."""
    monkeypatch.setattr(agents.shutil, "which", lambda name: None)


# --------------------------------------------------------------------------- session.check_org
def test_check_org_ok_with_estimate(sample, monkeypatch):
    cli_, p = sample
    assert cli_.main(["sync", "--quiet"]) == 0
    calls = []
    monkeypatch.setattr(session.subprocess, "run",
                        lambda cmd, **kw: calls.append(cmd) or completed(0, json.dumps({"Account": "111", "Arn": "arn:x"})))
    session.write_state("acme", last_login=(dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)).isoformat())
    r = session.check_org(config.load_orgs()[0])
    assert r["ok"] and r["account"] == "111" and r["probe_profile"] == "acme-devsecops-admin"
    assert 418 <= r["estimated_left_min"] <= 420
    assert calls[0][:3] == ["aws", "sts", "get-caller-identity"] and "acme-devsecops-admin" in calls[0]


@pytest.mark.parametrize("behaviour, expected", [
    (completed(255, stderr="Error when retrieving token from sso: Token has expired and refresh failed"), "expired"),
    (completed(0, stdout="not json"), "not JSON"),
    (FileNotFoundError(), "aws command not found"),
    (subprocess.TimeoutExpired("aws", 30), "timed out"),
])
def test_check_org_failures(sample, monkeypatch, behaviour, expected):
    cli_, _ = sample
    assert cli_.main(["sync", "--quiet"]) == 0

    def fake(cmd, **kw):
        if isinstance(behaviour, BaseException):
            raise behaviour
        return behaviour

    monkeypatch.setattr(session.subprocess, "run", fake)
    r = session.check_org(config.load_orgs()[0])
    assert not r["ok"]
    assert expected in (r["error"] or "") or (expected == "expired" and r["expired"])


def test_check_org_blocked_state_overrides_cached_credentials(sample, monkeypatch):
    assert sample[0].main(["sync", "--quiet"]) == 0
    monkeypatch.setattr(session.subprocess, "run", lambda cmd, **kw: completed(0, json.dumps({"Account": "1"})))
    session.write_state("acme", blocked=True)
    r = session.check_org(config.load_orgs()[0])
    assert not r["ok"] and r["expired"] and "expired" in r["error"]


def test_check_org_without_profiles():
    r = session.check_org({"name": "x", "accounts": [], "roles": {}})
    assert not r["ok"] and r["error"] == "no profiles defined"


def test_fmt_left_and_org_of_profile(sample):
    assert session.fmt_left(None) == "time left unknown" and session.fmt_left(125) == "~2h05m left (estimated)"
    assert session.org_of_profile("acme-prod-admin") == "acme" and session.org_of_profile("nope") is None


# --------------------------------------------------------------------------- status / login / list / envrc
def test_status_text_and_json(sample, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": True, "account": "111",
                                                            "probe_profile": "acme-devsecops-admin", "estimated_left_min": 90})
    assert cli_.main(["status"]) == 0
    assert "active · ~1h30m left (estimated) · account 111" in capsys.readouterr().out
    assert cli_.main(["status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["account"] == "111"
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": False, "expired": True, "error": "x"})
    assert cli_.main(["status"]) == 1
    out = capsys.readouterr().out
    assert "session expired" in out and "→ run: rolehop login acme" in out


def test_login_only_where_needed(sample, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setattr(cli, "portal_token_ok", lambda org: True)
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/aws")
    runs = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **kw: runs.append(cmd) or completed(0))
    states = iter([{"ok": False, "error": "expired"}, {"ok": True, "account": "111"}])
    monkeypatch.setattr(session, "check_org", lambda org: next(states))
    assert cli_.main(["login"]) == 0
    assert runs == [["aws", "sso", "login", "--sso-session", "acme", "--use-device-code"]]
    assert session.read_state("acme")["last_login"] and "logged in · account 111" in capsys.readouterr().out

    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 60})
    assert cli_.main(["login"]) == 0
    assert len(runs) == 1 and "already has a session" in capsys.readouterr().out

    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **kw: completed(1))
    assert cli_.main(["login", "--force"]) == 1
    assert "login failed (exit code 1)" in capsys.readouterr().err


def test_login_requires_aws_cli(sample, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert cli_.main(["login"]) == 2
    assert "aws command not found" in capsys.readouterr().err


def test_list_text_json_and_filter(sample, capsys):
    cli_, _ = sample
    assert cli_.main(["list"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("PROFILE") and "acme-prod-admin" in out
    assert cli_.main(["list", "--json", "--org", "acme"]) == 0
    assert {r["profile"] for r in json.loads(capsys.readouterr().out)} == {
        "acme-devsecops-admin", "acme-devsecops-ro", "acme-prod-admin"}


def test_envrc(sample, capsys):
    cli_, _ = sample
    assert cli_.main(["envrc", "acme-prod-admin", "--state", "acme-devsecops-admin", "--state-var", "TF_STATE"]) == 0
    out = capsys.readouterr().out
    assert "export AWS_PROFILE=acme-prod-admin" in out and "export TF_STATE=acme-devsecops-admin" in out
    assert "unset AWS_ACCESS_KEY_ID" in out
    assert cli_.main(["envrc", "nope"]) == 2
    assert cli_.main(["envrc", "acme-prod-admin", "--state-var", "1bad"]) == 2


def test_discover_prints_toml(portal, capsys):  # noqa: F811
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["discover", "acme"]) == 0
    out = capsys.readouterr().out
    assert '[[org.accounts]]\nname = "devsecops"' in out and '"Administrator", "PowerUser"' in out


def test_mark_and_which_org(sample, capsys):
    cli_, _ = sample
    assert cli_.main(["_mark", "acme", "blocked"]) == 0 and session.read_state("acme")["blocked"]
    assert cli_.main(["_mark", "acme", "clear"]) == 0 and not session.read_state("acme")["blocked"]
    assert cli_.main(["_mark", "unknown-org", "blocked"]) == 0 and not session.state_file("unknown-org").exists()
    assert cli_.main(["_which-org", "acme-prod-admin"]) == 0 and capsys.readouterr().out.strip() == "acme"
    assert cli_.main(["_which-org", "nope"]) == 1


# --------------------------------------------------------------------------- agent / setup
def test_agent_list_install_and_errors(sample, no_agents, capsys):
    cli_, p = sample
    assert cli_.main(["agent", "list", "--json"]) == 0
    assert not any(r["detected"] for r in json.loads(capsys.readouterr().out))
    assert cli_.main(["agent", "list"]) == 0 and capsys.readouterr().out.startswith("AGENT")
    assert cli_.main(["agent", "install"]) == 1  # nothing detected
    assert "No installed AI agents detected" in capsys.readouterr().out
    assert cli_.main(["agent", "install", "nope"]) == 2
    assert cli_.main(["agent", "install", "claude"]) == 0
    assert (p.home / ".claude/rules/aws.md").exists()
    capsys.readouterr()
    assert cli_.main(["agent", "rules"]) == 0 and capsys.readouterr().out.startswith("# AWS with rolehop")


def test_setup_without_config_is_not_interactive(env, no_agents, monkeypatch, capsys):
    cli_, p = env
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert cli_.main(["setup"]) == 1
    assert "rolehop init" in capsys.readouterr().out
    assert cli_.main(["setup", "--dry-run"]) == 0


def test_setup_with_config(sample, no_agents, monkeypatch, capsys):
    cli_, p = sample
    monkeypatch.setenv("SHELL", "/bin/zsh")
    assert cli_.main(["setup", "--no-agents"]) == 0
    out = capsys.readouterr().out
    assert "==> Done" in out and "skipped: --no-agents" in out
    assert "rolehop:acme" in p.aws.read_text() and (p.home / ".zshrc").exists()
    assert cli_.main(["setup"]) == 0
    assert "no agents detected" in capsys.readouterr().out


# --------------------------------------------------------------------------- portal client
def test_cached_token_errors(sample):
    with pytest.raises(errors.PortalError, match="no active session"):
        portal_api.cached_token("acme")
    paths.SSO_CACHE.mkdir(parents=True, exist_ok=True)
    import hashlib
    f = paths.SSO_CACHE / (hashlib.sha1(b"acme").hexdigest() + ".json")
    f.write_text(json.dumps({"expiresAt": "2099-01-01T00:00:00Z"}))
    with pytest.raises(errors.PortalError, match="no token"):
        portal_api.cached_token("acme")
    f.write_text(json.dumps({"accessToken": "t", "expiresAt": "2000-01-01T00:00:00Z"}))
    with pytest.raises(errors.PortalError, match="expired"):
        portal_api.cached_token("acme")
    f.write_text(json.dumps({"accessToken": "t", "expiresAt": "garbage"}))
    assert portal_api.cached_token("acme") == "t"


@pytest.mark.parametrize("exc, message", [
    (urllib.error.HTTPError("u", 401, "x", None, None), "rejected the token"),  # type: ignore[arg-type]
    (urllib.error.HTTPError("u", 500, "x", None, None), "HTTP error 500"),  # type: ignore[arg-type]
    (urllib.error.URLError("down"), "could not reach"),
])
def test_portal_get_errors(monkeypatch, exc, message):
    def boom(*a, **kw):
        raise exc
    monkeypatch.setattr("urllib.request.OpenerDirector.open", lambda self, req, *a, **kw: boom(req, None))
    with pytest.raises(errors.PortalError, match=message):
        portal_api.portal_get("us-east-1", "/assignment/accounts", "token", {})


def test_login_for_discovery_uses_a_temporary_config(sample, monkeypatch):
    seen = {}

    def fake(cmd, env):
        seen["cmd"], seen["config"] = cmd, env["AWS_CONFIG_FILE"]
        seen["content"] = open(env["AWS_CONFIG_FILE"]).read()
        return completed(0)

    monkeypatch.setattr(portal_api.subprocess, "run", fake)
    org = config.load_orgs()[0]
    assert portal_api.login_for_discovery(org)
    assert seen["cmd"][-1] == "--use-device-code" and "[sso-session acme]" in seen["content"]
    import os
    assert not os.path.exists(seen["config"]) and session.read_state("acme")["last_login"]


# --------------------------------------------------------------------------- runner
def test_runner_paths(sample, monkeypatch, capsys):
    _, _ = sample
    assert runner.run([], "soon", False, False, []) == 2
    monkeypatch.setattr(cli, "cmd_login", lambda a: 1)
    assert runner.run([], "1h", True, False, []) == 1
    monkeypatch.setattr(cli, "cmd_login", lambda a: 0)
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": None})
    assert runner.run([], "1h", False, False, []) == 75
    assert runner.run([], "1h", False, True, []) == 0
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 60})
    assert runner.run([], "2h", True, False, []) == 75
    assert "split the work, or run: rolehop run --max 0h45m" in capsys.readouterr().out


def test_runner_runs_the_command_and_reports_blocked_orgs(sample, monkeypatch, capsys):
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 480})

    def fake(cmd):
        session.write_state("acme", blocked=True)
        return completed(3)

    monkeypatch.setattr(runner.subprocess, "run", fake)
    assert runner.run([], "1h", False, False, ["claude", "-p", "x"]) == 3
    out = capsys.readouterr().out
    assert "The AWS session ended during the work in: acme" in out and "rolehop login acme" in out

    def missing(cmd):
        raise FileNotFoundError
    monkeypatch.setattr(runner.subprocess, "run", missing)
    assert runner.run([], "1h", False, False, ["nope"]) == 127


# --------------------------------------------------------------------------- hooks
def test_cwd_direnv_appends_export(tmp_path, monkeypatch):
    env_file = tmp_path / "claude.env"
    monkeypatch.setenv("CLAUDE_ENV_FILE", str(env_file))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/direnv")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: completed(0, "export AWS_PROFILE=x\n"))
    assert hooks.cwd_direnv(json.dumps({"new_cwd": str(tmp_path)})) == 0
    assert env_file.read_text() == "export AWS_PROFILE=x\n"
    assert hooks.cwd_direnv("not json") == 0
    assert hooks.cwd_direnv(json.dumps({"new_cwd": str(tmp_path / "missing")})) == 0


def test_herdr_title(monkeypatch):
    calls = []
    monkeypatch.setenv("HERDR_PANE_ID", "p1")
    monkeypatch.setenv("HERDR_BIN_PATH", "/opt/herdr")
    monkeypatch.setattr(subprocess, "Popen", lambda args, **kw: calls.append(args))
    hooks._herdr_title("⚠ AWS: run rolehop login acme")
    hooks._herdr_title(None)
    assert calls[0][-3:] == ["--title", "⚠ AWS: run rolehop login acme", "p1"] and "--clear-title" in calls[1]


# --------------------------------------------------------------------------- doctor
def test_doctor_reports_and_fixes(sample, no_agents, monkeypatch, capsys):
    cli_, p = sample
    monkeypatch.setattr(doctor, "aws_cli_version", lambda: (2, 30, 1))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    assert cli_.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "aws-cli" in out and "2.30.1" in out and "out of date" in out and "→ run: rolehop sync" in out
    assert "AWS_ACCESS_KEY_ID" in out and "no AI coding agents detected" in out
    assert "session:" not in out  # no cascade of session warnings while the profiles are not written
    assert "AKIAEXAMPLE" not in out  # never echo secrets
    assert cli_.main(["sync", "--quiet"]) == 0
    capsys.readouterr()
    assert cli_.main(["doctor"]) == 0
    assert "→ run: rolehop login acme" in capsys.readouterr().out
    assert cli_.main(["doctor", "--json"]) == 0
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)}
    assert checks["aws-config"]["status"] == "ok" and checks["orgs.toml"]["status"] == "ok"


def test_doctor_json_is_english_whatever_the_language(sample, no_agents, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setattr(doctor, "aws_cli_version", lambda: (2, 30, 1))
    assert cli_.main(["--lang", "es", "doctor", "--json"]) == 0
    details = " ".join(c["detail"] + c["fix"] for c in json.loads(capsys.readouterr().out))
    assert "out of date" in details and "desactualizado" not in details and "ejecuta" not in details


def test_doctor_errors(env, no_agents, monkeypatch, capsys):
    cli_, p = env
    monkeypatch.setattr(doctor, "aws_cli_version", lambda: None)
    assert cli_.main(["doctor"]) == 1  # no aws, no orgs.toml
    out = capsys.readouterr().out
    assert "✗ aws-cli" in out and "✗ orgs.toml" in out and "rolehop setup" in out
    monkeypatch.setattr(doctor, "aws_cli_version", lambda: (2, 10, 0))
    p.orgs.write_text(SAMPLE)
    p.aws.write_text("[profile acme-prod-admin]\nregion = eu-west-1\n")
    assert cli_.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "older than 2.22.0" in out and "conflict with generated profiles" in out


def test_doctor_online(sample, no_agents, monkeypatch, capsys):
    cli_, _ = sample
    assert cli_.main(["sync", "--quiet"]) == 0
    from rolehop import upgrade
    monkeypatch.setattr(doctor, "aws_cli_version", lambda: (2, 30, 0))
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 90})
    monkeypatch.setattr(upgrade, "latest_release", lambda: {"version": "99.0.0"})
    assert cli_.main(["doctor", "--online"]) == 0
    out = capsys.readouterr().out
    assert "active · ~1h30m left (estimated)" in out and "99.0.0 is available" in out


def test_aws_cli_version_parsing(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/bin/aws")
    monkeypatch.setattr(doctor.subprocess, "run",
                        lambda cmd, **kw: completed(0, "aws-cli/2.31.4 Python/3.13.7 Linux/6 exe/x86_64\n"))
    assert doctor.aws_cli_version() == (2, 31, 4)
    monkeypatch.setattr(doctor.subprocess, "run", lambda cmd, **kw: completed(0, "weird"))
    assert doctor.aws_cli_version() == ()
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    assert doctor.aws_cli_version() is None


# --------------------------------------------------------------------------- completion
def test_completion_scripts(sample, capsys):
    cli_, _ = sample
    parser = cli.build_parser()
    sp = completion.spec(parser)
    assert "status" in sp and "hook" not in sp and "_complete" not in sp and "--json" in sp["status"][1]
    for shell in ("bash", "zsh", "fish"):
        assert cli_.main(["completion", shell]) == 0
        script = capsys.readouterr().out
        assert "awslogin" in script and "refresh" in script
    assert "bashcompinit" in completion.zsh_script(parser)
    bash = completion.bash_script(parser)
    probe = bash + '\nCOMP_WORDS=(rolehop sta); COMP_CWORD=1; _rolehop; echo "${COMPREPLY[@]}"\n'
    assert subprocess.run(["bash", "-c", probe], capture_output=True, text=True).stdout.strip() == "status"


def test_dynamic_names(sample, capsys):
    cli_, _ = sample
    assert completion.names("orgs") == ["acme"]
    assert "acme-prod" in completion.names("targets") and "acme-prod-admin" in completion.names("profiles")
    assert completion.names("shells") == ["bash", "zsh", "fish"] and "claude" in completion.names("agents")
    assert cli_.main(["_complete", "orgs"]) == 0 and capsys.readouterr().out == "acme\n"


def test_dynamic_names_without_config(env):
    assert completion.names("orgs") == []


# --------------------------------------------------------------------------- debug output
def test_verbose_prints_debug_without_secrets(sample, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setattr(ui, "VERBOSE", False)
    assert cli_.main(["-v", "sync", "--quiet"]) == 0
    err = capsys.readouterr().err
    assert "[debug] rolehop" in err and "writing" in err
    monkeypatch.setattr(ui, "VERBOSE", False)
    ui.debug("hidden")
    assert capsys.readouterr().err == ""


def test_doctor_reinstalls_from_verified_releases(sample, monkeypatch, capsys):
    """rolehop is not on PyPI: suggesting `uv tool install rolehop` would install whatever someone publishes there."""
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/opt/bin/rolehop" if name == "rolehop" else None)
    cli.main(["doctor", "--json"])
    path = next(c for c in json.loads(capsys.readouterr().out) if c["name"] == "path")
    assert path["status"] == "warn" and path["fix"] == "run: rolehop upgrade --force"


def test_awslogin_is_a_shortcut_for_rolehop_login(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "main", lambda argv=None: seen.append(argv) or 0)
    monkeypatch.setattr("sys.argv", ["awslogin", "acme", "--force"])
    assert cli.awslogin_main() == 0
    assert seen == [["login", "acme", "--force"]]


# --------------------------------------------------------------------------- clearer status, languages, color
def test_status_says_run_sync_when_profiles_are_missing(sample, monkeypatch, capsys):
    """orgs.toml has the org but ~/.aws/config does not: tell the user to sync instead of a raw AWS error."""
    cli_, p = sample
    monkeypatch.setattr(session.subprocess, "run", lambda *a, **kw: pytest.fail("must not call AWS"))
    assert cli_.main(["status"]) == 1
    out = capsys.readouterr().out
    assert "profiles are not in" in out and "→ run: rolehop sync" in out
    r = session.check_org(config.load_orgs()[0])
    assert r["needs_sync"] and not r["ok"]


def test_status_aligns_names_and_summarizes(sample, monkeypatch, capsys):
    cli_, p = sample
    p.orgs.write_text(SAMPLE + """
[[org]]
name = "a-much-longer-org"
start_url = "https://x.awsapps.com/start"
sso_region = "us-east-1"
[org.roles]
admin = "Administrator"
[[org.accounts]]
name = "main"
id = "999999999999"
roles = ["admin"]
""")
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": org["name"] == "acme",
                                                            "account": "1", "estimated_left_min": 60, "expired": True})
    assert cli_.main(["status"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].index("active") == lines[1].index("session expired")  # aligned detail column
    assert lines[2].strip() == "→ run: rolehop login a-much-longer-org"
    assert lines[-1] == "1 of 2 organizations ready."


def test_language_command_and_precedence(sample, monkeypatch, capsys):
    from rolehop import i18n
    cli_, p = sample
    for var in ("ROLEHOP_LANG", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LANG", "pt_BR.UTF-8")
    assert i18n.resolve() == ("pt", "system")
    assert cli_.main(["language", "es"]) == 0
    assert "Idioma" in capsys.readouterr().out or i18n.resolve() == ("es", "settings")
    assert i18n.resolve() == ("es", "settings") and 'language = "es"' in paths.SETTINGS_PATH.read_text()
    monkeypatch.setenv("ROLEHOP_LANG", "en")
    assert i18n.resolve() == ("en", "env")
    i18n.set_language("pt")
    assert i18n.resolve() == ("pt", "flag")
    i18n.set_language(None)
    monkeypatch.delenv("ROLEHOP_LANG")
    assert cli_.main(["language", "auto"]) == 0 and i18n.resolve() == ("pt", "system")
    assert cli_.main(["language"]) == 0 and "pt" in capsys.readouterr().out


def test_lang_flag_translates_output_and_help(sample, monkeypatch, capsys):
    from rolehop import i18n
    cli_, p = sample
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": False, "needs_sync": True})
    assert cli_.main(["--lang", "es", "status"]) == 1
    out = capsys.readouterr().out
    assert "ejecuta: rolehop sync" in out
    with pytest.raises(SystemExit):
        cli_.main(["--lang", "pt", "--help"])
    assert "opções" in capsys.readouterr().out
    i18n.set_language(None)


def test_translations_never_crash_and_fall_back(monkeypatch):
    from rolehop import i18n
    monkeypatch.setattr(i18n, "catalog", lambda lang: {"Hello {name}": "Hola {nombre_mal}"})
    i18n.set_language("es")
    assert i18n._("Hello {name}", name="Ana") == "Hello Ana"   # broken placeholder -> English
    assert i18n._("Untranslated {x}", x=1) == "Untranslated 1"
    i18n.set_language(None)
    assert i18n.normalize("es_CO.UTF-8") == "es" and i18n.normalize("pt-BR") == "pt" and i18n.normalize("fr_FR") is None


def test_color_rules(monkeypatch, capsys):
    import io
    tty = io.StringIO()
    tty.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    assert ui.color_enabled(tty) and not ui.color_enabled(io.StringIO())
    monkeypatch.setenv("NO_COLOR", "1")
    assert not ui.color_enabled(tty)
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "dumb")
    assert not ui.color_enabled(tty)
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert ui.color_enabled(io.StringIO())
    monkeypatch.delenv("FORCE_COLOR")
    ui.echo("✓ done")
    assert capsys.readouterr().out == "✓ done\n"  # no escape codes when not a terminal


# --------------------------------------------------------------------------- review follow-ups
@pytest.mark.parametrize("stderr, code", [
    ("The config profile (acme-x) could not be found", "needs_sync"),
    ("Error loading SSO Token: Token for acme does not exist", "not_signed_in"),
    ("Error when retrieving token from sso: Token has expired and refresh failed", "expired"),
    ("An error occurred (ForbiddenException) when calling the GetRoleCredentials operation: No access", "forbidden"),
    ("Could not connect to the endpoint URL: \"https://sts.amazonaws.com/\"", "network"),
    ("Something else entirely", "aws_error"),
])
def test_classify_aws_errors(stderr, code):
    assert session.classify(stderr) == code


def test_status_groups_shared_fixes_and_sends_revoked_roles_to_refresh(sample, monkeypatch, capsys):
    cli_, p = sample
    p.orgs.write_text(SAMPLE + "\n".join(f'''
[[org]]
name = "{n}"
start_url = "https://{n}.awsapps.com/start"
sso_region = "us-east-1"
[org.roles]
admin = "Administrator"
[[org.accounts]]
name = "main"
id = "99999999999{i}"
roles = ["admin"]''' for i, n in enumerate(["beta", "gamma"])))
    codes = {"acme": "forbidden", "beta": "expired", "gamma": "not_signed_in"}
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": False, "code": codes[org["name"]],
                                                            "probe_profile": f"{org['name']}-main-admin"})
    assert cli_.main(["status"]) == 1
    out = capsys.readouterr().out
    assert "→ run: rolehop refresh acme" in out          # revoked role -> refresh, not login
    assert out.count("rolehop login") == 1 and "→ run: rolehop login\n" in out  # one shared fix for beta and gamma
    assert "! beta" in out and "! gamma" in out and "✗ acme" in out  # yellow for "act", red for broken


def test_status_json_keeps_a_stable_shape(sample, capsys):
    cli_, _ = sample
    assert cli_.main(["status", "--json"]) == 1
    r = json.loads(capsys.readouterr().out)[0]
    assert {"org", "ok", "code", "expired", "needs_sync", "blocked", "probe_profile", "error"} <= set(r)
    assert r["code"] == "needs_sync" and "/" not in r["error"].replace("~/.aws/config", "")


def test_settings_are_preserved_or_refused(sample, monkeypatch, capsys):
    from rolehop import i18n
    cli_, _ = sample
    paths.SETTINGS_PATH.write_text('theme = "dark"\nwidth = 3\nratio = 1.5\nnote = "ñandú 😀"\n')
    assert cli_.main(["language", "pt"]) == 0
    data = i18n.read_settings()
    assert data == {"theme": "dark", "width": 3, "ratio": 1.5, "note": "ñandú 😀", "language": "pt"}
    paths.SETTINGS_PATH.write_text("[ui]\ncolor = false\n")
    before = paths.SETTINGS_PATH.read_text()
    assert cli_.main(["language", "es"]) == 1
    assert paths.SETTINGS_PATH.read_text() == before and "Could not save the language" in capsys.readouterr().err
    paths.SETTINGS_PATH.write_text("not = = toml")
    assert cli_.main(["language", "es"]) == 1 and paths.SETTINGS_PATH.read_text() == "not = = toml"


def test_language_confirms_saved_value_and_names_the_override(sample, monkeypatch, capsys):
    cli_, _ = sample
    monkeypatch.setenv("ROLEHOP_LANG", "es")
    assert cli_.main(["language", "pt"]) == 0
    out = capsys.readouterr().out
    assert "Idioma guardado: Português (pt)." in out          # confirms what was saved, in the effective language
    assert "ROLEHOP_LANG tiene prioridad" in out and "unset ROLEHOP_LANG" in out


def test_corrupt_catalog_falls_back_to_english(monkeypatch, tmp_path):
    from rolehop import i18n
    folder = tmp_path / "locales" / "es"
    folder.mkdir(parents=True)
    (folder / "broken.json").write_text("{not json")
    (folder / "odd.json").write_text(json.dumps({"session expired": ["not", "a", "string"], "ok": "bien"}))

    class Files:
        def joinpath(self, *parts):
            return tmp_path.joinpath(*parts)

    monkeypatch.setattr(i18n.resources, "files", lambda pkg: Files())
    i18n.catalog.cache_clear()
    try:
        assert i18n.catalog("es") == {"ok": "bien"}
        i18n.set_language("es")
        assert i18n._("session expired") == "session expired"
    finally:
        i18n.catalog.cache_clear()
        i18n.set_language(None)


def test_lang_works_after_the_subcommand_and_not_after_double_dash(sample, monkeypatch, capsys):
    cli_, _ = sample
    assert cli_.main(["status", "--lang", "es"]) == 1
    assert "ejecuta: rolehop sync" in capsys.readouterr().out
    assert cli._preparse_lang(["run", "--", "tool", "--lang", "pt"]) is None
    with pytest.raises(SystemExit):
        cli_.main(["--lan", "es", "list"])  # abbreviations are rejected instead of silently ignored
    capsys.readouterr()


def test_unknown_command_suggests_and_hides_internal_ones(capsys):
    with pytest.raises(SystemExit):
        cli.main(["stauts"])
    err = capsys.readouterr().err
    assert "unknown command: stauts" in err and "Did you mean: rolehop status?" in err
    assert "_complete" not in err and "_which-org" not in err


def test_missing_config_prints_the_fix_on_stderr(env, capsys):
    cli_, _ = env
    assert cli_.main(["list"]) == 2
    err = capsys.readouterr().err
    assert "not found" in err and "→ run: rolehop init" in err


def test_purge_removes_settings(sample, capsys):
    cli_, _ = sample
    assert cli_.main(["language", "es"]) == 0 and paths.SETTINGS_PATH.exists()
    assert cli_.main(["uninstall", "--yes", "--purge"]) == 0
    assert not paths.SETTINGS_PATH.exists()


def test_ascii_terminal_does_not_crash(sample, tmp_path):
    import os
    import sys
    cli_, p = sample
    env = {**os.environ, "PYTHONIOENCODING": "ascii", "ROLEHOP_LANG": "es"}
    out = subprocess.run([sys.executable, "-m", "rolehop", "status"], capture_output=True, text=True, env=env,
                         encoding="ascii", errors="replace")
    assert out.returncode == 1 and "Traceback" not in out.stderr and "rolehop sync" in out.stdout


# --------------------------------------------------------------------------- expired access-portal token
def test_role_cache_file_matches_botocore_key(sample):
    """botocore (aws-cli v2) keys SSO role credentials by sha1 of compact sorted JSON with sessionName."""
    import hashlib
    org = config.load_orgs()[0]
    expected = hashlib.sha1(b'{"accountId":"111111111111","roleName":"Administrator","sessionName":"acme"}').hexdigest()
    assert portal_api.role_cache_file(org, "111111111111", "Administrator").name == f"{expected}.json"


def test_refresh_renews_an_expired_token_through_the_cli(portal, monkeypatch, capsys):  # noqa: F811
    """Token expired but the session is alive: drop the probe role's cached credentials so the AWS CLI renews it."""
    import hashlib
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    token = p.cache / f"{hashlib.sha1(b'acme').hexdigest()}.json"
    token.write_text(json.dumps({"accessToken": "FAKE-TOKEN", "expiresAt": "2000-01-01T00:00:00Z"}))
    cli_cache = p.tmp / "cli-cache"
    cli_cache.mkdir()
    monkeypatch.setattr(paths, "CLI_CACHE", cli_cache)
    org = config.load_orgs()[0]
    cached = portal_api.role_cache_file(org, "111111111111", "Administrator")  # probe profile acme-devsecops-admin
    cached.write_text("{}")

    def fake_cli(o):  # what the AWS CLI does when it has to fetch new role credentials: renew and save the token
        assert not cached.exists(), "the cached role credentials must be gone before probing"
        exp = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        token.write_text(json.dumps({"accessToken": "FAKE-TOKEN", "expiresAt": exp}))
        return {"ok": True}

    monkeypatch.setattr(session, "check_org", fake_cli)
    assert cli_.main(["refresh", "--dry-run"]) == 0
    assert "+ " in capsys.readouterr().out  # the inventory was read after the renewal


def test_refresh_suggests_forced_login_when_renewal_fails(portal, monkeypatch, capsys):  # noqa: F811
    import hashlib
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    (p.cache / f"{hashlib.sha1(b'acme').hexdigest()}.json").write_text(
        json.dumps({"accessToken": "FAKE-TOKEN", "expiresAt": "2000-01-01T00:00:00Z"}))
    monkeypatch.setattr(paths, "CLI_CACHE", p.tmp / "cli-cache")
    monkeypatch.setattr(session, "check_org", lambda o: {"ok": True})  # STS still answers from cached credentials
    assert cli_.main(["refresh"]) == 1
    assert "→ run: rolehop login acme" in capsys.readouterr().err


def _expire_token(p, org="acme"):
    import hashlib
    f = p.cache / f"{hashlib.sha1(org.encode()).hexdigest()}.json"
    f.write_text(json.dumps({"accessToken": "FAKE-TOKEN", "expiresAt": "2000-01-01T00:00:00Z"}))
    return f


def test_failed_renewal_restores_the_cached_role_credentials(sample, monkeypatch):
    cli_, p = sample
    assert cli_.main(["sync", "--quiet"]) == 0
    p.cache.mkdir(parents=True, exist_ok=True)
    _expire_token(p)
    org = config.load_orgs()[0]
    cached = portal_api.role_cache_file(org, "111111111111", "Administrator")
    cached.write_text('{"still": "valid"}')
    seen = []
    monkeypatch.setattr(session, "check_org", lambda o: seen.append(cached.exists()) or {"ok": False, "code": "expired"})
    result = portal_api.renew_access_token(org)
    assert seen == [False]                                     # moved aside while the CLI was probed
    assert not result["renewed"] and cached.read_text() == '{"still": "valid"}'  # put back: still usable
    assert list(cached.parent.glob("*.rolehop-*")) == []      # no backup left behind


def test_chained_probe_renews_through_an_sso_profile(sample, monkeypatch):
    cli_, p = sample
    p.orgs.write_text(SAMPLE.replace('default_role = "admin"', 'probe_profile = "acme-deploy"') + '''
[[org.assume_roles]]
name = "deploy"
role_arn = "arn:aws:iam::222222222222:role/Deploy"
source = "devsecops-admin"
''')
    assert cli_.main(["sync", "--quiet"]) == 0
    probed = []
    monkeypatch.setattr(session, "check_org", lambda o: probed.append(config.probe_profile(o)) or {"ok": True})
    portal_api.renew_access_token(config.load_orgs()[0])
    assert probed == ["acme-devsecops-admin"]


def test_renewal_without_sso_profiles_or_unsynced_does_nothing(sample, monkeypatch):
    monkeypatch.setattr(session, "check_org", lambda o: pytest.fail("must not probe"))
    org = config.load_orgs()[0]
    assert portal_api.renew_access_token(org)["code"] == "needs_sync"   # profiles not written yet
    monkeypatch.setattr(config, "catalog", lambda orgs: [])
    assert portal_api.renew_access_token(org)["code"] == "no_profiles"


def test_network_errors_do_not_trigger_renewal(portal, monkeypatch, capsys):  # noqa: F811
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    monkeypatch.setattr(portal_api, "ENDPOINT_FOR_TESTS", "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.setattr(portal_api, "renew_access_token", lambda o: pytest.fail("network errors must not renew"))
    assert cli_.main(["refresh"]) == 1
    err = capsys.readouterr().err
    assert "could not reach the access portal" in err and "→ run: rolehop doctor" in err


def test_network_failure_during_renewal_points_to_doctor(portal, monkeypatch, capsys):  # noqa: F811
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    _expire_token(p)
    monkeypatch.setattr(session, "check_org", lambda o: {"ok": False, "code": "network", "error": "Could not connect"})
    assert cli_.main(["refresh"]) == 1
    err = capsys.readouterr().err
    assert "could not reach AWS" in err and "→ run: rolehop doctor" in err


def test_login_signs_in_again_when_the_token_cannot_be_renewed(sample, monkeypatch, capsys):
    cli_, p = sample
    assert cli_.main(["sync", "--quiet"]) == 0
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/aws")
    runs = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **kw: runs.append(cmd) or completed(0))
    monkeypatch.setattr(session, "check_org", lambda o: {"ok": True, "account": "111"})  # cached role credentials
    monkeypatch.setattr(portal_api, "token_valid", lambda name: False)
    monkeypatch.setattr(portal_api, "renew_access_token", lambda o: {"renewed": False, "code": "expired", "error": None})
    assert cli_.main(["login"]) == 0
    assert runs and runs[0][:4] == ["aws", "sso", "login", "--sso-session"]
    assert "could not renew it; signing in again" in capsys.readouterr().out
    monkeypatch.setattr(portal_api, "renew_access_token", lambda o: {"renewed": True, "code": None, "error": None})
    runs.clear()
    assert cli_.main(["login"]) == 0 and runs == [] and "already has a session" in capsys.readouterr().out


@pytest.mark.parametrize("lang, expected", [("es", "→ ejecuta: rolehop login acme"), ("pt", "→ execute: rolehop login acme")])
def test_dead_session_hint_is_localized(portal, monkeypatch, capsys, lang, expected):  # noqa: F811
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    _expire_token(p)
    monkeypatch.setattr(session, "check_org", lambda o: {"ok": False, "code": "expired"})
    assert cli_.main(["--lang", lang, "refresh"]) == 1
    assert expected in capsys.readouterr().err


def test_discover_renews_an_expired_token(portal, monkeypatch, capsys):  # noqa: F811
    cli_, p = portal
    p.orgs.write_text(SAMPLE)
    assert cli_.main(["sync", "--quiet"]) == 0
    token = _expire_token(p)

    def fake_cli(o):
        exp = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        token.write_text(json.dumps({"accessToken": "FAKE-TOKEN", "expiresAt": exp}))
        return {"ok": True}

    monkeypatch.setattr(session, "check_org", fake_cli)
    assert cli_.main(["discover", "acme"]) == 0
    assert "[[org.accounts]]" in capsys.readouterr().out
