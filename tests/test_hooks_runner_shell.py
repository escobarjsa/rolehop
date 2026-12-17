from __future__ import annotations

import json

import pytest

from rolehop import hooks, runner, shellrc
from rolehop import session


def run_hook(capsys, payload, fmt="claude"):
    capsys.readouterr()
    assert hooks.post_tool(fmt, json.dumps(payload)) == 0
    out = capsys.readouterr().out.strip()
    return json.loads(out) if out.startswith("{") else out


EXPIRED = "Error when retrieving token from sso: Token has expired and refresh failed"


def test_hook_detects_expiry_and_marks_blocked(sample, capsys):
    cli, p = sample
    out = run_hook(capsys, {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                            "tool_input": {"command": "AWS_PROFILE=acme-prod-admin aws s3 ls"},
                            "error": f"Exit code 255\n{EXPIRED}"})
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert "rolehop login acme" in ctx
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUseFailure"
    assert session.read_state("acme")["blocked"] is True


def test_hook_clears_mark_after_success(sample, capsys):
    cli, _ = sample
    session.write_state("acme", blocked=True, blocked_at="2026-01-01T00:00:00+00:00")
    out = run_hook(capsys, {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                            "tool_input": {"command": "aws s3 ls --profile acme-prod-admin"},
                            "tool_response": {"stdout": "ok", "stderr": ""}})
    assert out == ""
    st = session.read_state("acme")
    assert st["blocked"] is False and st["blocked_at"] is None


def test_hook_no_false_positives(sample, capsys):
    # Legitimate data on stdout (CloudTrail) and non-AWS commands.
    assert run_hook(capsys, {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                             "tool_input": {"command": "aws cloudtrail lookup-events"},
                             "tool_response": {"stdout": '{"EventName":"ExpiredTokenException"}', "stderr": ""}}) == ""
    assert run_hook(capsys, {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                             "tool_input": {"command": 'grep -n "Token has expired" notes.txt'},
                             "error": "Exit code 1\nToken has expired and refresh failed"}) == ""
    assert run_hook(capsys, {"hook_event_name": "PostToolUse", "tool_name": "Read",
                             "tool_input": {"file_path": "x"}}) == ""


def test_hook_invalid_json_does_not_fail(sample):
    assert hooks.post_tool("claude", "this is not json") == 0


def test_hook_generic_format(sample, capsys):
    out = run_hook(capsys, {"tool_name": "shell", "tool_input": {"command": "terraform plan"},
                            "error": EXPIRED}, fmt="text")
    assert "rolehop login" in out


def test_parse_minutes():
    assert runner.parse_minutes("90m") == 90
    assert runner.parse_minutes("3h") == 180
    assert runner.parse_minutes("1h30m") == 90
    assert runner.parse_minutes("120") == 120
    assert runner.parse_minutes("eight") is None
    assert runner.parse_minutes("") is None


def test_run_does_not_start_without_session(sample, capsys, monkeypatch):
    cli, _ = sample
    monkeypatch.setattr(session, "check_org", lambda org: {"org": org["name"], "ok": False, "code": "not_signed_in"})
    assert runner.run([], "3h", False, False, []) == 75
    captured = capsys.readouterr()
    assert "not signed in" in captured.out
    assert "Nothing was started" in captured.err and "→ run: rolehop run --login --max 3h" in captured.err


def test_run_insufficient_and_sufficient_time(sample, capsys, monkeypatch):
    cli, _ = sample
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 120})
    assert runner.run([], "3h", False, False, []) == 75
    assert "run: rolehop run --login --max 3h" in capsys.readouterr().out
    monkeypatch.setattr(session, "check_org", lambda org: {"ok": True, "estimated_left_min": 470})
    assert runner.run([], "6h", False, False, ["true"]) == 0
    assert runner.run([], "1h", False, False, ["false"]) == 1


def test_shellrc_idempotent(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir()
    (home / ".zshrc").write_text("# mine\n")
    monkeypatch.setattr(shellrc.shutil, "which", lambda name: "/usr/bin/direnv" if name == "direnv" else None)
    msgs = shellrc.ensure_shell_integration(home=home, shell="zsh")
    text = (home / ".zshrc").read_text()
    assert text.startswith("# mine\n") and shellrc.MARK_BEGIN in text and ".local/bin" in text
    assert "direnv hook zsh" in text
    assert any("Backup" in m for m in msgs)
    again = shellrc.ensure_shell_integration(home=home, shell="zsh")
    assert (home / ".zshrc").read_text() == text and "already has" in again[0]


def test_shellrc_fish_and_dry_run(tmp_path, monkeypatch):
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setattr(shellrc.shutil, "which", lambda name: None)
    msgs = shellrc.ensure_shell_integration(home=home, shell="fish", dry_run=True)
    assert "[dry-run]" in msgs[0] and not (home / ".config/fish/config.fish").exists()
    shellrc.ensure_shell_integration(home=home, shell="fish")
    assert "fish_add_path" in (home / ".config/fish/config.fish").read_text()


def failure(command, error=EXPIRED):
    return {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_input": {"command": command},
            "error": f"Exit code 255\n{error}"}


@pytest.mark.parametrize("command", [
    "sudo aws s3 ls",
    "sudo -u deploy aws s3 ls",
    "/usr/local/bin/aws s3 ls",
    "env FOO=1 aws s3 ls",
    'FOO="a b" aws s3 ls',
    "timeout -s KILL 5m aws s3 sync . s3://b",
    "bash -c 'aws s3 ls'",
    'bash -lc "cd infra && terraform plan"',
    "cd infra\naws s3 ls",
    "terraform \\\n  plan",
    "if true; then aws s3 ls; fi",
    "for b in a b; do aws s3 ls $b; done",
    "! aws s3 ls",
    "{ aws s3 ls; }",
    "echo `aws s3 ls`",
    "cat ids | xargs -n 1 aws ec2 describe-instances --instance-ids",
    "uv run terraform plan",
    "uv run --group dev cdk deploy",
    "npx cdk deploy",
    "npx aws-cdk@2 deploy",
    "pnpm exec cdk deploy",
    "direnv exec . aws s3 ls",
    "helm list",
    "pulumi up",
])
def test_hook_recognizes_aws_commands(sample, capsys, command):
    assert "rolehop login" in str(run_hook(capsys, failure(command)))


@pytest.mark.parametrize("command", [
    "grep -rn aws docs",
    "cat aws.log",
    "echo aws",
    "man aws",
    "which aws",
    "command -v aws",
    'git commit -m "fix: aws login"',
    "sudo cat /var/log/aws.log",
    "uv run pytest",
    "",
])
def test_hook_ignores_commands_that_only_mention_aws(sample, capsys, command):
    assert run_hook(capsys, failure(command)) == ""


@pytest.mark.parametrize("command", ["python deploy.py", "uv run python3.12 -m jobs.sync", "node index.js", "make deploy",
                                     "./deploy.sh", "bash scripts/deploy.sh"])
def test_hook_detects_expiry_inside_scripts(sample, capsys, command):
    """A boto3 script, a Makefile… can call AWS: only the unambiguous SSO messages count for them."""
    assert "rolehop login" in str(run_hook(capsys, failure(command)))
    assert run_hook(capsys, failure(command, "ExpiredTokenException: some other service")) == ""


def test_script_output_on_stdout_is_not_an_expiry(sample, capsys):
    assert run_hook(capsys, {"tool_name": "run_shell_command", "tool_input": {"command": "python report.py"},
                             "tool_response": {"llmContent": f"log: {EXPIRED}"}}, fmt="gemini") == ""


@pytest.mark.parametrize("command", ["python report.py", "helm lint chart"])
def test_only_aws_commands_clear_the_mark(sample, capsys, monkeypatch, command):
    """A script that succeeds proves nothing about the session."""
    monkeypatch.setenv("AWS_PROFILE", "acme-prod-admin")
    session.write_state("acme", blocked=True, blocked_at="2026-01-01T00:00:00+00:00")
    run_hook(capsys, {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": command},
                      "tool_response": {"stdout": "ok", "stderr": ""}})
    assert session.read_state("acme")["blocked"] is True


@pytest.mark.parametrize("command", ['AWS_PROFILE="acme-prod-admin" aws s3 ls', "aws s3 ls --profile 'acme-prod-admin'"])
def test_hook_reads_quoted_profiles(sample, capsys, command):
    assert "rolehop login acme" in str(run_hook(capsys, failure(command)))
