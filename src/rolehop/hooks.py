"""Hooks for AI agents: detect an expired SSO session after a shell command, and load direnv on directory change.

They never block anything or read credentials. On any error they exit silently (exit code 0).
The post-command hook runs after every shell command of the agent, so modules are imported only where they are needed
(tests/test_entry.py checks it).
"""

from __future__ import annotations

import json
import os
import re
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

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
    from rolehop import config, errors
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
    if not pane:
        return
    import shutil
    import subprocess
    herdr = os.environ.get("HERDR_BIN_PATH") or shutil.which("herdr")
    if not herdr:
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
    from rolehop import expiry
    # A script that mentions an expired token may be talking about another service: only the SSO messages count.
    expired_re = expiry.EXPIRED_RE if use == "aws" else expiry.STRICT_EXPIRED_RE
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
            expired = use == "aws" and bool(expiry.STRICT_EXPIRED_RE.search(_get(data, *COMBINED_KEYS)))

    if expired:
        _session_expired(_profile(cmd), fmt, event)
    elif use == "aws" and not failed:  # only a successful AWS command proves the session works
        _session_works(_profile(cmd), fmt, event)
    return 0


def _profile(cmd: str) -> str:
    found = PROFILE_RE.findall(cmd) or PROFILE_FLAG_RE.findall(cmd)
    return found[-1] if found else os.environ.get("AWS_PROFILE", "")


def _session_expired(profile: str, fmt: str, event: str) -> None:
    """Mark the organization as blocked and tell the agent to stop using AWS."""
    import datetime as dt

    from rolehop import session
    from rolehop.i18n import _
    org = _org_for(profile)
    who = org or "<org>"
    if org:
        session.write_state(org, blocked=True, blocked_at=dt.datetime.now(dt.UTC).isoformat())
    _herdr_title("! " + _("AWS: rolehop login {org}", org=who))  # short, human-visible pane title
    # The context below is for the AI agent: it stays in English on purpose (agents reply in the user's language).
    _emit(fmt, event, f"AWS SSO: the session for organization '{who}' has expired (profile: {profile or 'unknown'}). "
                      f"STOP using AWS: do not retry, and do not switch to another profile to work around it. Ask the user "
                      f"to run this in their terminal: rolehop login {who} . Meanwhile, you can continue with tasks that do "
                      f"not use AWS. Once the user confirms, resume where you left off.")


def _is_blocked(state: dict) -> bool:
    return bool(state.get("blocked") or state.get("blocked_at"))


def _ending_soon(state: dict) -> int | None:
    """Minutes left when the session is about to end and the agent has not been told since the last login."""
    from rolehop import expiry
    last_login = state.get("last_login")
    if not last_login or state.get("warned") == last_login:
        return None
    left = expiry.minutes_left(last_login, state.get("session_hours"))
    return left if left and left <= expiry.ENDING_SOON_MIN else None  # 0: AWS still answers, so the estimate was wrong


def _session_works(profile: str, fmt: str, event: str) -> None:
    """After a successful AWS command: clear the blocked mark, and warn once if the session is about to end."""
    from rolehop import paths
    states: dict[str, dict] = {}
    for file in paths.STATE_DIR.glob("*.json"):
        try:
            state = json.loads(file.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(state, dict) and (_is_blocked(state) or _ending_soon(state)):
            states[file.stem] = state
    if not states:  # the usual case: nothing to do, and orgs.toml was not even read
        return
    org = _org_for(profile)
    if org not in states:
        return
    from rolehop import session
    state = states[org]
    if _is_blocked(state):
        session.write_state(org, blocked=False, blocked_at=None)
        _herdr_title(None)
    if minutes := _ending_soon(state):
        session.write_state(org, warned=state["last_login"])
        _emit(fmt, event, f"AWS SSO: the session for organization '{org}' ends in about {minutes} minutes (estimated). "
                          f"Nothing has failed: keep working, but do what needs AWS first and do not start long AWS "
                          f"operations. Tell the user now that they can renew it by running this in their terminal: "
                          f"rolehop login {org} --force")


def cwd_direnv(stdin: str | None = None) -> int:
    """CwdChanged hook (Claude Code): load the approved .envrc of the new directory via $CLAUDE_ENV_FILE."""
    import shutil
    import subprocess
    env_file = os.environ.get("CLAUDE_ENV_FILE")
    direnv = shutil.which("direnv")
    if not env_file or not direnv:
        return 0
    try:
        data = json.loads(stdin if stdin is not None else sys.stdin.read())
    except (ValueError, OSError):
        return 0
    new_cwd = data.get("new_cwd") or data.get("cwd") if isinstance(data, dict) else None
    if not new_cwd or not os.path.isdir(new_cwd):
        return 0
    try:
        out = subprocess.run([direnv, "export", "bash"], cwd=new_cwd, capture_output=True, text=True, timeout=10)
        if out.stdout:
            with open(env_file, "a") as fh:
                fh.write(out.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 0
