"""Hooks for AI agents: detect an expired SSO session after a shell command, and load direnv on directory change.

They never block anything or read credentials. On any error they exit silently (exit code 0).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from rolehop import config, errors, paths, session
from rolehop.i18n import _

# Programs that call AWS with the active profile.
AWS_PROGRAMS = {"aws", "rolehop", "terraform", "tofu", "terragrunt", "cdk", "aws-cdk", "sam", "eksctl", "kubectl"}
# Programs that can call AWS, or not: an expiry message counts, but their success proves nothing about the session.
MAYBE_PROGRAMS = {"helm", "helmfile", "pulumi", "packer", "ansible", "ansible-playbook", "serverless", "sls", "cdktf",
                  "s5cmd", "node", "make", "just"}
PYTHON_RE = re.compile(r"^python[\d.]*$")
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}
# Programs that run another program, given as their arguments.
WRAPPERS = {"sudo", "env", "time", "nice", "nohup", "timeout", "command", "exec", "xargs", "watch", "npx", "bunx", "uvx"}
SHELLS = {"bash", "sh", "zsh"}
RUNNERS = {"uv": {"run"}, "poetry": {"run"}, "pipenv": {"run"}, "npm": {"exec", "x"}, "pnpm": {"exec", "dlx"},
           "yarn": {"exec", "dlx"}, "mise": {"exec", "x"}, "direnv": {"exec"}}
VALUE_OPTIONS = {"-u", "-g", "-n", "-s", "-k", "-p", "-I", "-L", "-P", "--user", "--group", "--signal", "--with",
                 "--extra", "--package", "--project", "--directory"}
SEGMENT_RE = re.compile(r"[;&|(\n`]")
ASSIGNMENT_RE = re.compile(r"""(?:^|(?<=\s))[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)""")
DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")
PROFILE_RE = re.compile(r"""AWS_PROFILE=["']?([A-Za-z0-9_.-]+)""")
PROFILE_FLAG_RE = re.compile(r"""--profile[ =]["']?([A-Za-z0-9_.-]+)""")
ORG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")

# Fields where each agent delivers the command and its output (tried in order).
COMMAND_KEYS = (("tool_input", "command"), ("toolArgs", "command"), ("tool_input", "cmd"), ("command",))
STDERR_KEYS = (("tool_response", "stderr"), ("tool_result", "stderr"), ("stderr",))
ERROR_KEYS = (("error",), ("tool_response", "error"), ("tool_result", "error"), ("toolResult", "error"))
# Combined output (stdout+stderr together) for agents that do not separate stderr (Gemini, Qwen, Copilot).
COMBINED_KEYS = (("tool_response", "llmContent"), ("tool_response", "returnDisplay"), ("tool_response", "output"),
                 ("toolResult", "textResultForLlm"), ("tool_result", "textResultForLlm"), ("tool_response",))
TOOL_KEYS = (("tool_name",), ("toolName",), ("tool",))
SHELL_TOOLS = {"bash", "shell", "run_shell_command", "execute_command", "exec_command", "local_shell", "terminal",
               "execute_bash"}
# With combined output the generic "ExpiredToken" is not accepted (it shows up in legitimate data, e.g. CloudTrail).
STRICT_EXPIRED_RE = re.compile(
    r"Error when retrieving token from sso|The SSO session associated with this profile has expired"
    r"|UnauthorizedSSOToken|Token has expired and refresh failed|refresh cached SSO token failed"
    r"|InvalidGrantException|SSO session.{0,40}(has expired|is invalid)|Error loading SSO Token")


def aws_use(cmd: str) -> str:
    """Whether a shell command uses AWS: "aws" (it does), "maybe" (it can, e.g. a script) or "" (no reason to think so).

    It looks at the program each part of the command line runs, so `grep aws notes.txt` does not count. This is a
    heuristic, not a shell parser: it only decides whether an expiry message in the output is worth reporting.
    """
    if "AWS_PROFILE=" in cmd:
        return "aws"
    found = ""
    for segment in SEGMENT_RE.split(cmd.replace("\\\n", " ")):
        use = _segment_use(segment)
        if use == "aws":
            return use
        found = found or use
    return found


def _segment_use(segment: str) -> str:
    words = [w.strip("'\"") for w in ASSIGNMENT_RE.sub("", segment).split()]
    wrapped = shell = False
    while words:
        word = words.pop(0)
        program = word.rsplit("/", 1)[-1].split("@", 1)[0]
        if program in AWS_PROGRAMS:
            return "aws"
        if program in MAYBE_PROGRAMS or PYTHON_RE.match(program) or word.startswith("./") or program.endswith(".sh"):
            return "maybe"
        if not program or word in KEYWORDS:
            continue
        if program in SHELLS:
            wrapped = shell = True
        elif program in WRAPPERS:
            if program == "command" and words and words[0] in ("-v", "-V"):  # only asks where the program is
                return ""
            wrapped = True
        elif program in RUNNERS and words and words[0] in RUNNERS[program]:
            if program == "direnv":
                del words[1:2]  # direnv exec DIR COMMAND
            words.pop(0)
            wrapped = True
        elif wrapped and word.startswith("-"):
            # An option may take a value (`sudo -u deploy aws`): skip the next word unless it is already a program.
            if not shell and word in VALUE_OPTIONS and words and words[0] not in AWS_PROGRAMS:
                words.pop(0)
        elif wrapped and DURATION_RE.match(word):
            continue
        else:
            return ""
    return ""


def _get(data: dict, *paths: tuple[str, ...]) -> str:
    for path in paths:
        cur: Any = data
        for key in path:
            if isinstance(cur, str) and cur.lstrip().startswith("{"):  # e.g. Copilot toolArgs as JSON
                try:
                    cur = json.loads(cur)
                except ValueError:
                    cur = None
            cur = cur.get(key) if isinstance(cur, dict) else None
            if cur is None:
                break
        if isinstance(cur, str) and cur:
            return cur
    return ""


def _org_for(profile: str) -> str:
    org = None
    try:
        for row in config.catalog(config.load_orgs()):
            if row["profile"] == profile:
                org = row["org"]
                break
    except errors.ConfigError:
        pass
    org = org or (profile.split("-", 1)[0] if profile else "")
    return org if ORG_RE.match(org or "") else ""


def _herdr_title(text: str | None) -> None:
    pane = os.environ.get("HERDR_PANE_ID")
    herdr = os.environ.get("HERDR_BIN_PATH") or shutil.which("herdr")
    if not pane or not herdr:
        return
    args = [herdr, "pane", "report-metadata", "--source", "rolehop"]
    args += ["--title", text] if text else ["--clear-title"]
    try:
        subprocess.Popen(args + [pane], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError:
        pass


def _emit(fmt: str, event: str, message: str) -> None:
    """Return context to the agent in its own format."""
    default_event = {"claude": "PostToolUse", "codex": "PostToolUse", "qwen": "PostToolUse", "gemini": "AfterTool",
                     "copilot": "PostToolUse"}
    if fmt in ("claude", "codex", "qwen", "gemini"):
        out: dict[str, Any] = {"hookSpecificOutput": {"hookEventName": event or default_event[fmt], "additionalContext": message}}
    elif fmt == "copilot":
        out = {"additionalContext": message,
               "hookSpecificOutput": {"hookEventName": event or "PostToolUse", "additionalContext": message}}
    else:  # generic: plain text on stdout
        print(message)
        return
    print(json.dumps(out, ensure_ascii=False))


def post_tool(fmt: str = "claude", stdin: str | None = None) -> int:
    """Post-shell-command hook: detect an expired SSO session and notify the agent."""
    try:
        data = json.loads(stdin if stdin is not None else sys.stdin.read())
    except (ValueError, OSError):
        return 0
    if not isinstance(data, dict):
        return 0
    tool = _get(data, *TOOL_KEYS).lower()
    if tool and tool not in SHELL_TOOLS:
        return 0
    cmd = _get(data, *COMMAND_KEYS)
    use = aws_use(cmd)
    if not use:
        return 0
    # A script that mentions an expired token may be talking about another service: only the SSO messages count.
    expired_re = session.EXPIRED_RE if use == "aws" else STRICT_EXPIRED_RE
    event = _get(data, ("hook_event_name",), ("hookEventName",), ("event",))
    error_text = _get(data, *ERROR_KEYS)
    failed = "Failure" in event or bool(error_text)
    if failed:
        expired = bool(expired_re.search(error_text or _get(data, *COMBINED_KEYS)))
    else:
        stderr = _get(data, *STDERR_KEYS)
        if stderr or ("tool_response" in data and isinstance(data["tool_response"], dict)
                      and "stderr" in data["tool_response"]):
            expired = bool(expired_re.search(stderr))
        else:  # stdout and stderr together: what a script prints is not evidence
            expired = use == "aws" and bool(STRICT_EXPIRED_RE.search(_get(data, *COMBINED_KEYS)))

    state_dir = paths.STATE_DIR
    if not expired:
        if failed or use != "aws":  # only a successful AWS command proves the session works
            return 0
        marked = [p for p in state_dir.glob("*.json")] if state_dir.exists() else []
        if not any('"blocked": true' in p.read_text() or '"blocked_at": "' in p.read_text() for p in marked):
            return 0

    m = PROFILE_RE.findall(cmd) or PROFILE_FLAG_RE.findall(cmd)
    profile = m[-1] if m else os.environ.get("AWS_PROFILE", "")
    org = _org_for(profile)

    if expired:
        who = org or "<org>"
        if org:
            session.write_state(org, blocked=True, blocked_at=dt.datetime.now(dt.UTC).isoformat())
        _herdr_title("! " + _("AWS: rolehop login {org}", org=who))  # short, human-visible pane title
        # The context below is for the AI agent: it stays in English on purpose (agents reply in the user's language).
        msg = (f"AWS SSO: the session for organization '{who}' has expired (profile: {profile or 'unknown'}). "
               f"STOP using AWS: do not retry, and do not switch to another profile to work around it. Ask the user "
               f"to run this in their terminal: rolehop login {who} . Meanwhile, you can continue with tasks that do not "
               f"use AWS. Once the user confirms, resume where you left off.")
        _emit(fmt, event, msg)
        return 0

    if org:
        f = state_dir / f"{org}.json"
        if f.exists() and ('"blocked": true' in f.read_text() or '"blocked_at": "' in f.read_text()):
            session.write_state(org, blocked=False, blocked_at=None)
            _herdr_title(None)
    return 0


def cwd_direnv(stdin: str | None = None) -> int:
    """CwdChanged hook (Claude Code): load the approved .envrc of the new directory via $CLAUDE_ENV_FILE."""
    env_file = os.environ.get("CLAUDE_ENV_FILE")
    direnv = shutil.which("direnv")
    if not env_file or not direnv:
        return 0
    try:
        data = json.loads(stdin if stdin is not None else sys.stdin.read())
    except (ValueError, OSError):
        return 0
    new_cwd = data.get("new_cwd") or data.get("cwd") if isinstance(data, dict) else None
    if not new_cwd or not Path(new_cwd).is_dir():
        return 0
    try:
        out = subprocess.run([direnv, "export", "bash"], cwd=new_cwd, capture_output=True, text=True, timeout=10)
        if out.stdout:
            with open(env_file, "a") as fh:
                fh.write(out.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 0
