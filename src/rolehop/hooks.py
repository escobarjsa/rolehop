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
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "done", "fi"}
# Programs that run another program, given as their arguments.
WRAPPERS = {"sudo", "doas", "env", "time", "nice", "nohup", "timeout", "stdbuf", "setsid", "command", "builtin", "exec",
            "noglob", "xargs", "parallel", "watch", "npx", "bunx", "uvx", "busybox", "unbuffer", "chronic", "flock"}
FED_BY_STDIN = {"xargs", "parallel"}  # the command's arguments come from the previous command's output
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish", "script"}  # script -c CMD runs a shell too
RUNNERS = {"uv": {"run"}, "poetry": {"run"}, "pipenv": {"run"}, "npm": {"exec", "x"}, "pnpm": {"exec", "dlx"},
           "yarn": {"exec", "dlx"}, "mise": {"exec", "x"}, "direnv": {"exec"}, "pipx": {"run"}}
VALUE_OPTIONS = {"-u", "-g", "-n", "-s", "-k", "-p", "-I", "-L", "-P", "--user", "--group", "--signal", "--with",
                 "--extra", "--package", "--project", "--directory"}
ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")
PROFILE_RE = re.compile(r"""AWS_PROFILE=["']?([A-Za-z0-9_.-]+)""")
PROFILE_FLAG_RE = re.compile(r"""--profile[ =]["']?([A-Za-z0-9_.-]+)""")
ORG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
MAX_COMMAND = 100_000      # longer commands are only searched as text (parsing them could pass the hook's timeout)
MAX_DEPTH = 4              # nested bash -c / eval levels that are parsed
PUNCTUATION = "();<>|&\n`"
SEPARATOR_CHARS = set(";&|()\n`")
REDIRECT_CHARS = set("<>&")
HEREDOC_RE = re.compile(r"(?<!<)<<(-?)\s*(['\"]?)([A-Za-z_][\w.-]*)\2")

# Fields where each agent delivers the command and its output (tried in order).
COMMAND_KEYS = (("tool_input", "command"), ("toolArgs", "command"), ("tool_input", "cmd"), ("command",))
STDERR_KEYS = (("tool_response", "stderr"), ("tool_result", "stderr"), ("stderr",))
ERROR_KEYS = (("error",), ("tool_response", "error"), ("tool_result", "error"), ("toolResult", "error"))
# Combined output (stdout+stderr together) for agents that do not separate stderr (Gemini, Qwen, Copilot).
COMBINED_KEYS = (("tool_response", "llmContent"), ("tool_response", "returnDisplay"), ("tool_response", "output"),
                 ("toolResult", "textResultForLlm"), ("tool_result", "textResultForLlm"), ("tool_response",))
TOOL_KEYS = (("tool_name",), ("toolName",), ("tool",))
SHELL_TOOLS = {"bash", "shell", "run_shell_command", "execute_command", "exec_command", "local_shell", "terminal",
               "execute_bash", "monitor"}  # Claude Code's Monitor tool runs shell commands too


def _program(word: str) -> str:
    """The program a word runs: its file name, without a version pin (`aws-cdk@2`) or `.exe` (WSL)."""
    name = word.rsplit("/", 1)[-1].split("@", 1)[0]
    return name[:-4] if name.lower().endswith(".exe") else name


def _tokens(cmd: str) -> list[str]:
    """Shell words, with quotes and escapes resolved like the shell does (`a\\ws`, `exp""ort` → aws, export).

    Separators and redirections become their own tokens. Unbalanced quotes fall back to a rough split: never an error.
    """
    import shlex
    lexer = shlex.shlex(cmd, posix=True, punctuation_chars=PUNCTUATION)
    lexer.whitespace = " \t\r"  # newlines separate commands
    lexer.whitespace_split = True
    lexer.commenters = ""      # a comment would also swallow the newline that ends it
    try:
        return list(lexer)
    except ValueError:
        spaced = re.sub(r"([;&|()<>`\n])", r" \1 ", cmd)
        return [w.replace("'", "").replace('"', "").replace("\\", "") for w in spaced.split()]


def _drop_heredocs(cmd: str) -> str:
    """Remove here-document bodies (text written to a file), unless a shell runs them."""
    if "<<" not in cmd:
        return cmd
    lines, out, i = cmd.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        match = HEREDOC_RE.search(line)
        if not match:
            continue
        end, body = match.group(3), []
        while i < len(lines) and (lines[i].lstrip("\t") if match.group(1) else lines[i]) != end:
            body.append(lines[i])
            i += 1
        i += 1  # the closing delimiter
        if any(_program(w) in SHELLS for w in re.split(r"[\s|;&]+", line)):
            out += body
    return "\n".join(out)


# A parsed command: (word as written, program, its arguments, dynamic). "dynamic" means the arguments cannot be read
# from the command line (a program in a variable, a shell reading stdin, xargs…).
Command = tuple[str, str, list[str], bool]


def _parse(cmd: str, depth: int = 0) -> list[Command]:
    if depth > MAX_DEPTH:
        return [("", "", [], True)]
    tokens = _tokens(_drop_heredocs(cmd.replace("\\\n", " ")))
    found: list[Command] = []
    words: list[str] = []
    here: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok and set(tok) <= SEPARATOR_CHARS:
            found += _command(words, here, depth)
            words, here = [], []
        elif tok and set(tok) <= REDIRECT_CHARS | SEPARATOR_CHARS and ("<" in tok or ">" in tok):
            if tok == "<<<" and i + 1 < len(tokens):  # a here-string: the text a shell would run
                here.append(tokens[i + 1])
            i += 1                                    # skip the redirection target
        else:
            words.append(tok)
        i += 1
    return found + _command(words, here, depth)


def _command(words: list[str], here: list[str], depth: int) -> list[Command]:
    """Look through wrappers, runners and shells for the program one simple command runs."""
    i, wrapped, fed = 0, False, False
    while i < len(words):
        word = words[i]
        i += 1
        if ASSIGNMENT_RE.match(word) or not word or word in KEYWORDS:
            continue
        program = _program(word)
        if PYTHON_RE.match(program) and words[i:i + 1] == ["-m"] and i + 1 < len(words) \
                and words[i + 1] in ("awscli", "rolehop"):
            program = "aws" if words[i + 1] == "awscli" else "rolehop"
            i += 2
        if program in AWS_PROGRAMS or program in MAYBE_PROGRAMS or PYTHON_RE.match(program) or word.startswith("./") \
                or program.endswith(".sh"):
            return [(word, program, words[i:], fed)]
        if program == "eval":
            return _parse(" ".join(words[i:]), depth + 1)
        if program in SHELLS:
            while i < len(words) and words[i].startswith("-"):
                option = words[i]
                i += 1
                if not option.startswith("--") and "c" in option:  # -c, -lc, -ec, script -qc
                    return _parse(words[i], depth + 1) if i < len(words) else []
            if i < len(words):                                     # bash script.sh
                return [(words[i], _program(words[i]), words[i + 1:], fed)]
            ran = [c for text in here for c in _parse(text, depth + 1)]
            return ran or [(word, program, [], True)]              # a shell reading commands from stdin
        if program == "find":
            for k in range(i, len(words)):
                if words[k] in ("-exec", "-execdir", "-ok", "-okdir"):
                    return _command(words[k + 1:], [], depth)
            return [(word, program, words[i:], fed)]
        if program in WRAPPERS:
            if program == "command" and words[i:i + 1] in (["-v"], ["-V"]):  # only asks where the program is
                return []
            wrapped, fed = True, fed or program in FED_BY_STDIN
            continue
        if program in RUNNERS and words[i:i + 1] and words[i] in RUNNERS[program]:
            i += 2 if program == "direnv" else 1  # direnv exec DIR COMMAND
            wrapped = True
            continue
        if wrapped and word.startswith("-"):
            # An option may take a value (`sudo -u deploy aws`): skip the next word unless it is already a program.
            if word in VALUE_OPTIONS and i < len(words) and _program(words[i]) not in AWS_PROGRAMS:
                i += 1
            continue
        if wrapped and DURATION_RE.match(word):
            continue
        if word.startswith("$"):  # a program held in a variable
            return [(word, "", words[i:], True)]
        return [(word, program, words[i:], fed)]
    return []


def commands(cmd: str) -> list[tuple[str, str, list[str]]]:
    """The programs a shell command line runs: (word as written, program name, its arguments), one per command.

    It resolves quotes and escapes, and looks through wrappers, runners, `bash -c`, `eval`, `find -exec`, here-strings
    and here-documents fed to a shell. This is a heuristic, not a shell: it is never used to run anything.
    """
    return [(word, program, args) for word, program, args, _dynamic in _parse(cmd[:MAX_COMMAND])]


def aws_use(cmd: str) -> str:
    """Whether a shell command uses AWS: "aws" (it does), "maybe" (it can, e.g. a script) or "" (no reason to think so).

    Only the programs it runs count, so `grep aws notes.txt` does not. It decides whether an expiry message in the
    output is worth reporting.
    """
    if "AWS_PROFILE=" in cmd:
        return "aws"
    found = ""
    for word, program, _args in commands(cmd):
        if program in AWS_PROGRAMS:
            return "aws"
        if program in MAYBE_PROGRAMS or PYTHON_RE.match(program) or word.startswith("./") or program.endswith(".sh"):
            found = "maybe"
    return found


# Options of the aws CLI that take a value, so the next word is not a subcommand.
AWS_VALUE_OPTIONS = {"--profile", "--region", "--output", "--endpoint-url", "--query", "--color", "--ca-bundle",
                     "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"}
AWS_LOCAL_COMMANDS = {"help", "configure", "history", "cli-dev"}      # answered without calling AWS
TF_PROGRAMS = {"terraform", "tofu", "terragrunt"}
TF_REMOTE_COMMANDS = {"init", "plan", "apply", "destroy", "refresh", "import", "state", "output", "run-all"}


def _positionals(args: list[str], value_options: set[str]) -> list[str]:
    """Arguments that are not options, skipping the value of options that take one."""
    out, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-"):
            skip = arg in value_options
        else:
            out.append(arg)
    return out


def proves_session(cmd: str) -> bool:
    """True if the command, having succeeded, shows that the SSO session works: it called AWS with a profile.

    `aws --version`, `aws configure list`, `terraform fmt`, `rolehop list` or a grep that mentions AWS_PROFILE= succeed
    without credentials, so they must not clear a "session expired" mark.
    """
    for _word, program, args in commands(cmd):
        if program == "aws" and "--version" not in args:
            words = _positionals(args, AWS_VALUE_OPTIONS)
            if words and words[0] not in AWS_LOCAL_COMMANDS and "help" not in words[1:3]:
                return True
        elif program in TF_PROGRAMS:
            words = _positionals(args, set())
            if words and words[0] in TF_REMOTE_COMMANDS:
                return True
    return False


# --------------------------------------------------------------------------- the command guard (PreToolUse)
ROLEHOP_VALUE_OPTIONS = {"--lang", "--max", "--org"}
SECRET_KEY_RE = re.compile(r"secret|token|access_key|credential", re.I)   # `aws configure get <key>` that prints one
# Variables that point AWS tools (or rolehop's own requests) at another server or certificate: the SSO token would go
# wherever they say.
REDIRECT_ENV_RE = re.compile(r"(?<![\w])(?:AWS_ENDPOINT_URL\w*|AWS_CA_BUNDLE|SSL_CERT_(?:FILE|DIR)|REQUESTS_CA_BUNDLE"
                             r"|CURL_CA_BUNDLE|(?i:(?:https?|all)_proxy))=")
# Used when the command line alone cannot tell (a program in a variable, a shell reading stdin, xargs…).
SECRET_TEXT_RE = re.compile(r"export-credentials|get-role-credentials|configure\s+get\s+\S*(?:secret|token|access_key)"
                            r"|(?:^|\s)--debug\b|\.aws/+(?:\./)*(?:sso|cli|credentials)")
PATH_LIKE_RE = re.compile(r"""[^\s'"(),=]*/\.[^\s'"(),]*|^\.[^\s'"(),/]+/[^\s'"(),]*""")  # has a dot folder
READ_SAFE = {"ls", "stat", "cd", "pushd", "test", "[", "du"}  # look at names, never at contents
GLOB_CHARS = set("*?[")

CREDENTIALS = "it prints AWS credentials"
DEBUG = "aws --debug prints every request header, including the SSO token and credentials"
CACHE = "it reads the AWS CLI's cached SSO tokens or credentials"
LOGIN = "signing in needs the user in the browser"
REDIRECT = "it points AWS tools at another server, proxy or certificate, which could send the SSO token elsewhere"


def _aws_secret_path(path: str) -> bool:
    """True if a path (absolute, after ~ / $HOME expansion) reaches into an .aws folder beyond its config file."""
    import fnmatch
    import posixpath
    parts = posixpath.normpath(path).split("/")
    for k, part in enumerate(parts):
        if part == ".aws" or (part.startswith(".") and GLOB_CHARS & set(part) and fnmatch.fnmatch(".aws", part)):
            rest = parts[k + 1:]
            return not (rest and re.fullmatch(r"config(\.bak-[\w.-]+)?", rest[0]) and len(rest) == 1)
    return False


def _expand(word: str, home: str, cwd: str | None) -> str | None:
    """The absolute path a word names, as far as it can be told; None for options and plain words without a folder."""
    import posixpath
    word = re.sub(r"^(?:~[\w.-]*|\$HOME|\$\{HOME[^}]*\})(?=/|$)", home, word)
    if word.startswith("/"):
        return word
    if cwd and not word.startswith(("-", "$")):
        return posixpath.join(cwd, word)
    return None


def guard_reason(cmd: str, cwd: str | None = None) -> str | None:
    """Why the agent must not run this command, or None. Deny rules miss wrappers and options; this does not."""
    import os
    import posixpath
    if len(cmd) > MAX_COMMAND:
        return CREDENTIALS if SECRET_TEXT_RE.search(re.sub(r"[\\'\"]", "", cmd)) else None
    home = os.path.expanduser("~")
    parsed = _parse(cmd)
    for word, program, args, dynamic in parsed:
        if program not in READ_SAFE:
            for arg in [word, *args]:  # paths anywhere in a word, even inside a Python one-liner
                for candidate in PATH_LIKE_RE.findall(arg):
                    if _aws_secret_path(_expand(candidate, home, cwd) or candidate):
                        return CACHE
        if program in ("cd", "pushd"):
            target = _expand(args[0], home, cwd) if args else home
            if target:
                cwd = posixpath.normpath(target)
            continue
        if cwd and program not in AWS_PROGRAMS | READ_SAFE:
            for token in args:
                path = _expand(token, home, cwd)
                if path and _aws_secret_path(path):
                    return CACHE
        if program == "aws":
            if any(arg == "--debug" or arg.startswith("--debug=") for arg in args):
                return DEBUG
            words = _positionals(args, AWS_VALUE_OPTIONS)
            if words[:2] in (["configure", "export-credentials"], ["sso", "get-role-credentials"]):
                return CREDENTIALS
            if words[:2] == ["configure", "get"] and any(SECRET_KEY_RE.search(w) for w in words[2:]):
                return CREDENTIALS
            if words[:2] in (["sso", "login"], ["configure", "sso"]):
                return LOGIN
        elif program == "rolehop":
            words = _positionals(args, ROLEHOP_VALUE_OPTIONS)
            if words[:1] == ["login"] or (words[:1] in (["run"], ["refresh"]) and "--login" in args):
                return LOGIN
            if words[:1] == ["_mark"]:
                return "only rolehop's own hooks may change the session state"
        elif program == "awslogin":
            return LOGIN
        elif program == "direnv" and args[:1] == ["allow"]:
            return "only the user approves .envrc files"
        if dynamic and SECRET_TEXT_RE.search(re.sub(r"[\\'\"]", "", cmd)):
            return CREDENTIALS
    if any(program in AWS_PROGRAMS for _w, program, _a, _d in parsed) and REDIRECT_ENV_RE.search(cmd):
        return REDIRECT
    return None


def pre_tool(fmt: str = "claude", stdin: str | None = None) -> int:
    """Pre-shell-command hook: refuse commands that expose credentials or need the user (exit code 2 blocks the call)."""
    try:
        data = json.loads(stdin if stdin is not None else sys.stdin.read())
    except (ValueError, OSError, RecursionError):
        return 0
    if not isinstance(data, dict):
        return 0
    tool = _get(data, *TOOL_KEYS).lower()
    if tool and tool not in SHELL_TOOLS:
        return 0
    cwd = _get(data, ("cwd",), ("tool_input", "workdir"), ("tool_input", "cwd")) or None
    reason = guard_reason(_get(data, *COMMAND_KEYS), cwd)
    if reason is None:
        return 0
    # For the AI agent: English on purpose, like the post-command hook (agents reply in the user's language).
    print(f"rolehop blocked this command: {reason}. Use AWS through profiles instead (AWS_PROFILE=<profile> aws ...). "
          f"If the user needs this, ask them to run it in their own terminal.", file=sys.stderr)
    return 2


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
    except (ValueError, OSError, RecursionError):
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
    elif use == "aws" and not failed:
        _session_works(_profile(cmd), fmt, event, proves_session(cmd))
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


def _session_works(profile: str, fmt: str, event: str, proves: bool) -> None:
    """After a successful AWS command: clear the blocked mark if it really called AWS, and warn once if the session is
    about to end."""
    from rolehop import paths
    states: dict[str, dict] = {}
    for file in paths.STATE_DIR.glob("*.json"):
        try:
            state = json.loads(file.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(state, dict) and ((proves and _is_blocked(state)) or _ending_soon(state)):
            states[file.stem] = state
    if not states:  # the usual case: nothing to do, and orgs.toml was not even read
        return
    org = _org_for(profile)
    if org not in states:
        return
    from rolehop import session
    state = states[org]
    if proves and _is_blocked(state):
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
