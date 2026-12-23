"""The agent hook runs after every shell command: it must not load the whole CLI."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from rolehop import entry

HEAVY = ("rolehop.cli", "rolehop.config", "rolehop.i18n", "argparse", "tomllib", "importlib.resources", "urllib.request",
         "subprocess", "shutil")


@pytest.mark.parametrize("kind", ["post-tool", "pre-tool"])
@pytest.mark.parametrize("command", ["ls -la", "aws s3 ls", "aws configure export-credentials"])
def test_hook_loads_only_what_it_needs(sample, command, kind):
    _, p = sample
    (p.state).mkdir(parents=True)
    (p.state / "acme.json").write_text('{"last_login": "2026-01-01T00:00:00+00:00", "session_hours": 8}')
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "tool_response": {"stdout": "", "stderr": ""}})
    code = ("import sys; before = set(sys.modules); from rolehop.entry import main; "
            f"sys.argv = ['rolehop', 'hook', '{kind}', '--format', 'claude']; rc = main(); "
            f"print([m for m in {HEAVY!r} if m in set(sys.modules) - before], rc)")
    out = subprocess.run([sys.executable, "-c", code], input=payload, capture_output=True, text=True, check=True)
    blocked = kind == "pre-tool" and "export-credentials" in command
    assert out.stdout.strip() == ("[] 2" if blocked else "[] 0"), out.stdout + out.stderr


def test_commands_do_not_load_the_http_client(sample):
    code = "import sys; from rolehop import cli; cli.build_parser(); print('urllib.request' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip() == "False"


def run_entry(monkeypatch, argv, stdin=""):
    import io
    monkeypatch.setattr(sys, "argv", ["rolehop", *argv])
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return entry.main()


def test_entry_runs_the_hook(sample, monkeypatch, capsys):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "aws s3 ls --profile acme-prod-admin"},
                          "error": "Error when retrieving token from sso"})
    assert run_entry(monkeypatch, ["hook", "post-tool", "--format", "codex"], payload) == 0
    assert "rolehop login acme" in capsys.readouterr().out
    assert run_entry(monkeypatch, ["hook", "post-tool"], payload) == 0          # the default format
    assert "hookSpecificOutput" in capsys.readouterr().out


def test_entry_hook_never_fails(sample, monkeypatch):
    from rolehop import hooks

    def broken(*_args):
        raise RuntimeError("bug")

    monkeypatch.setattr(hooks, "post_tool", broken)
    monkeypatch.setattr(hooks, "cwd_direnv", broken)
    assert run_entry(monkeypatch, ["hook", "post-tool", "--format", "claude"], "{}") == 0
    assert run_entry(monkeypatch, ["hook", "cwd"], "{}") == 0


def test_entry_leaves_everything_else_to_the_cli(sample, monkeypatch, capsys):
    assert run_entry(monkeypatch, ["list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["org"] == "acme"
    with pytest.raises(SystemExit):
        run_entry(monkeypatch, ["hook", "post-tool", "--format", "nope"])      # argparse explains the mistake
