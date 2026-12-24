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
            "noglob", "nocorrect", "repeat", "xargs", "parallel", "watch", "npx", "bunx", "uvx", "busybox", "unbuffer",
            "chronic", "flock", "ionice", "chrt", "taskset", "strace", "ltrace", "unshare", "nsenter", "firejail", "gdb",
            "valgrind", "proot"}
DEFERRED = {"tmux", "screen", "at", "batch", "systemd-run", "coproc", "dtach", "abduco"}  # run a command given as text
INTERPRETERS = {"node", "ruby", "perl", "php", "lua", "bun", "deno"}
DYNAMIC_CHARS = set("$`{}")
GUARDED_PROGRAMS = {"aws", "rolehop", "awslogin", "direnv", "terraform", "tofu", "terragrunt", "cdk", "sam", "eksctl",
                    "kubectl"}
SHELL_VALUE_OPTIONS = {"-O", "+O", "-o", "+o", "--rcfile", "--init-file"}
FED_BY_STDIN = {"xargs", "parallel"}  # the command's arguments come from the previous command's output
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish", "script"}  # script -c CMD runs a shell too
RUNNERS = {"uv": {"run"}, "poetry": {"run"}, "pipenv": {"run"}, "npm": {"exec", "x"}, "pnpm": {"exec", "dlx"},
           "yarn": {"exec", "dlx"}, "mise": {"exec", "x"}, "direnv": {"exec"}, "pipx": {"run"}}
VALUE_OPTIONS = {"-u", "-g", "-n", "-s", "-k", "-p", "-I", "-L", "-P", "-C", "-a", "-c", "--user", "--group", "--signal",
                 "--with", "--extra", "--package", "--project", "--directory", "--from", "--spec", "--chdir", "--cpu-list"}
ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")
PROFILE_RE = re.compile(r"""AWS_PROFILE=["']?([A-Za-z0-9_.-]+)""")
PROFILE_FLAG_RE = re.compile(r"""--profile[ =]["']?([A-Za-z0-9_.-]+)""")
ORG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
MAX_COMMAND = 32_000       # longer commands are only searched as text (parsing them could pass the hook's timeout)
MAX_SEGMENTS = 4_000       # commands with more separators than this are only searched as text, like long ones
MAX_EVALS = 200            # likewise for eval, which parses the rest of the line again at each level
MAX_DEPTH = 6              # nested bash -c / eval levels that are parsed (deeper: only the text is checked)
PUNCTUATION = "();<>|&\n`"
SEPARATOR_CHARS = set(";&|()\n`")
REDIRECT_CHARS = set("<>&")
# The whole delimiter word: the shell removes its quotes and backslashes (`<<E"OF"` ends at a line `EOF`).
HEREDOC_RE = re.compile(r"(?<!<)<<(-?)[ \t]*((?:[^\s;&|<>()'\"\\]|'[^'\n]*'|\"[^\"\n]*\"|\\.)+)")
UNQUOTE_RE = re.compile(r"'([^']*)'|\"([^\"]*)\"|\\(.)")
REUSED_BODY_RE = re.compile(r"\||[<>]\(")  # a here-document whose output goes to a pipe or process substitution
# On Codex, programs that keep reading lines and run them (Codex can type those lines later, without any hook).
CODEX_STDIN_RE = re.compile(r"\bread\b[^\n]{0,200}?\beval\b|\bsystem\s*\(\s*\$0|\bsystem\s+\$_|\bexec\s*\(\s*input\s*\("
                            r"|(?:^|[;&]\s*)xargs\b[^|;\n]{0,200}?\b(?:sh|bash|zsh|dash)\s+-c\b")
ANSI_C_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c(.)|(.))", re.S)
ANSI_C_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}

# Fields where each agent delivers the command and its output (tried in order).
COMMAND_KEYS = (("tool_input", "command"), ("toolArgs", "command"), ("tool_input", "cmd"), ("command",))
STDERR_KEYS = (("tool_response", "stderr"), ("tool_result", "stderr"), ("stderr",))
ERROR_KEYS = (("error",), ("tool_response", "error"), ("tool_result", "error"), ("toolResult", "error"))
# Combined output (stdout+stderr together) for agents that do not separate stderr (Gemini, Qwen, Copilot).
COMBINED_KEYS = (("tool_response", "llmContent"), ("tool_response", "returnDisplay"), ("tool_response", "output"),
                 ("toolResult", "textResultForLlm"), ("tool_result", "textResultForLlm"), ("tool_response",))
TOOL_KEYS = (("tool_name",), ("toolName",), ("tool",))
EDIT_TOOLS = {"edit", "write", "multiedit", "notebookedit", "apply_patch"}  # Claude Code's file tools, Codex's patch
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.M)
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
    lexer.commenters = ""      # comments are removed by _preprocess, which knows about quotes
    try:
        return list(lexer)
    except ValueError:
        spaced = re.sub(r"([;&|()<>`\n])", r" \1 ", cmd)
        return [w.replace("'", "").replace('"', "").replace("\\", "") for w in spaced.split()]


def _writes_only(owner: str) -> bool:
    """True if the command that owns a here-document only writes it somewhere (`cat > notes.md <<EOF`), or reads it as a
    message (`git commit -F -`, `gh pr create --body-file -`)."""
    words = owner.split()
    if not words:
        return False
    program = _program(words[0])
    if program in ("cat", "tee"):
        return True
    if program in MESSAGE_PROGRAMS:
        return any(w in ("-F-", "--file=-", "--body-file=-", "--notes-file=-")
                   or (w in ("-F", "--file", "--body-file", "--notes-file") and words[k + 1:k + 2] == ["-"])
                   for k, w in enumerate(words))
    return False


def _ansi_c(body: str) -> str:
    """The text of a `$'…'` string, escapes decoded like bash does."""
    def decode(match: re.Match) -> str:
        hexa, uni, wide, octal, control, other = match.groups()
        try:
            if hexa or uni or wide:
                return chr(int(hexa or uni or wide, 16))
            if octal:
                return chr(int(octal, 8) & 0xFF)
        except ValueError:
            return ""
        if control:
            return chr(ord(control) & 0x1F)
        other = other or ""
        return ANSI_C_SIMPLE.get(other, other if other in "\\'\"?" else "\\" + other)
    return ANSI_C_RE.sub(decode, body)


def _preprocess(cmd: str, unclosed: list[bool] | None = None) -> str:
    """Join line continuations, drop comments, and drop here-document bodies that are only written to a file.

    One linear pass with a stack of contexts (quotes, `$(…)`), so `echo "<<EOF"` or `# see <<EOF` start nothing, while
    `git commit -m "$(cat <<'EOF' … EOF)"` is understood. Bodies fed to a shell, `source` or a pipe stay as commands.
    """
    import bisect
    cmd = cmd.replace("\\\n", "")  # bash joins the two lines, even inside a word
    out: list[str] = []
    line: list[str] = []           # the current output line
    line_len = 0                   # its length
    owner_start = 0                # where the current simple command starts in `line`
    stack = [""]                   # "" code, "'" or '"' quoted, "(" inside $( … ) or ( … )
    pending: list[tuple[str, bool, bool, int]] = []  # delimiter, <<-, only written, offset in `line`
    lines: dict[tuple[bool, str], list[int]] | None = None
    i, n = 0, len(cmd)

    def emit(text: str) -> None:
        nonlocal line_len
        out.append(text)
        line.append(text)
        line_len += len(text)

    while i < n:
        c, top = cmd[i], stack[-1]
        if top == "'":
            if c == "'":
                stack.pop()
        elif top == '"':
            if c == "\\" and i + 1 < n:
                emit(cmd[i:i + 2])
                i += 2
                continue
            if c == '"':
                stack.pop()
            elif cmd.startswith("$(", i):
                stack.append("(")
                emit("$(")
                i += 2
                owner_start = line_len
                continue
        elif c == "\\" and i + 1 < n:
            emit(cmd[i:i + 2])
            i += 2
            continue
        elif c == "$" and cmd.startswith("$'", i):  # $'…': backslash escapes, `\'` included; decoded for the tokenizer
            j = i + 2
            while j < n and cmd[j] != "'":
                j += 2 if cmd[j] == "\\" else 1
            if j < n:
                emit("'" + _ansi_c(cmd[i + 2:j]).replace("'", "'\\''") + "'")
                i = j + 1
                continue
            stack.append("'")  # never closed: the rest is quoted text, and `unclosed` reports it
        elif c in "'\"":
            stack.append(c)
        elif c == "(":
            stack.append("(")
            emit(c)
            i += 1
            owner_start = line_len
            continue
        elif c == ")" and top == "(":
            stack.pop()
        elif c in ";&|":
            emit(c)
            i += 1
            owner_start = line_len
            continue
        elif c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|)"
                           or (cmd[i - 1] == "(" and (i < 2 or cmd[i - 2] in " \t\n;&|($<>"))):
            # Not after `@(`, `*(` or `name(`: those are extended globs or zsh qualifiers, where `#` is not a comment.
            end = cmd.find("\n", i)
            i = n if end == -1 else end
            continue
        elif c == "<" and cmd.startswith("<<", i) and not cmd.startswith("<<<", i) and (i == 0 or cmd[i - 1] != "<"):
            match = HEREDOC_RE.match(cmd, i) if len(pending) < 10 else None
            delimiter = UNQUOTE_RE.sub(lambda m: m.group(1) or m.group(2) or m.group(3) or "", match.group(2)) if match \
                else ""
            if match and delimiter:
                offset = line_len
                owner = "".join(line)[owner_start:]
                pending.append((delimiter, bool(match.group(1)), _writes_only(owner), offset))
                emit(cmd[i:match.end()])
                i = match.end()
                continue
        if c == "\n" and top not in ("'", '"'):
            emit("\n")
            i += 1
            text = "".join(line)
            for delimiter, dash, written, offset in pending:
                # `bash <<EOF`, `cat <<EOF | bash`, `cat <<EOF > >(bash)`: the body is read as commands, so there is
                # nothing to skip and nothing to search.
                if not written or REUSED_BODY_RE.search(text, offset):
                    continue
                if lines is None:  # where each line starts, built once: finding a delimiter never rescans the text
                    lines, start = {}, 0
                    for raw in cmd.split("\n"):
                        lines.setdefault((False, raw), []).append(start)
                        lines.setdefault((True, raw.lstrip("\t")), []).append(start)
                        start += len(raw) + 1
                starts = lines.get((dash, delimiter), [])
                k = bisect.bisect_left(starts, i)
                if k < len(starts):  # no delimiter line: the guard may have misread it, so the rest stays commands
                    i = min(cmd.find("\n", starts[k]) + 1 or n, n)
            pending = []
            line, line_len, owner_start = [], 0, 0
            continue
        emit(c)
        i += 1
    if unclosed is not None and len(stack) > 1:  # a quote or $( never closed: the shell and the guard may disagree
        unclosed.append(True)
    return "".join(out)


def _substitutions(word: str) -> list[str]:
    """The commands inside `$(...)` and backticks of one word (they survive in double quotes)."""
    found: list[str] = []
    start = word.find("$(")
    while start != -1 and len(found) < 20:
        depth, end = 0, len(word)
        for k in range(start + 1, len(word)):
            if word[k] == "(":
                depth += 1
            elif word[k] == ")":
                depth -= 1
                if depth == 0:
                    end = k
                    break
        found.append(word[start + 2:end])
        start = word.find("$(", end)
    if "`" in word:
        found += word.split("`")[1:40:2]
    return found


# A parsed command: (word as written, program, its arguments, dynamic, redirections). "dynamic" means what runs cannot be
# read from the command line (a program in a variable, a shell reading stdin, an inline script, xargs…). Redirections are
# (operator, target) pairs.
Command = tuple[str, str, list[str], bool, list[tuple[str, str]]]
UNKNOWN: Command = ("", "", [], True, [])


def _parse(cmd: str, depth: int = 0, tokens: list[str] | None = None) -> list[Command]:
    if depth > MAX_DEPTH:  # too deep to follow: say so, so that the text is checked instead
        return [UNKNOWN]
    if tokens is None:
        tokens = _tokens(_preprocess(cmd) if depth == 0 else cmd)
    found: list[Command] = []
    words: list[str] = []
    here: list[str] = []
    redirects: list[tuple[str, str]] = []

    def flush() -> None:
        nonlocal words, here, redirects
        for word in words:
            if "$(" in word or "`" in word:
                for inner in _substitutions(word):
                    found.extend(_parse(inner, depth + 1))
        found.extend(_command(words, here, redirects, depth))
        words, here, redirects = [], [], []

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok and set(tok) <= SEPARATOR_CHARS | REDIRECT_CHARS:
            if "(" in tok or ")" in tok or not set(tok) & set("<>"):  # ; && | ( ) `  <( >(
                flush()
            else:                                                     # a redirection
                if words and words[-1].isdigit():                    # 2>&1: the number is a file descriptor
                    words.pop()
                target = tokens[i + 1] if i + 1 < len(tokens) else ""
                if tok == "<<<":                                      # a here-string: text a shell may run
                    here.append(target)
                redirects.append((tok, target))                       # here-documents too: they feed stdin
                i += 1
        else:
            words.append(tok)
        i += 1
    flush()
    return found


def _command(words: list[str], here: list[str], redirects: list[tuple[str, str]], depth: int) -> list[Command]:
    """Look through wrappers, runners and shells for the program one simple command runs."""
    if depth > MAX_DEPTH:  # e.g. `find -exec find -exec …`: never recurse without a bound
        return [UNKNOWN]
    i, wrapped, fed = 0, False, False
    alone: list[Command] = []  # a wrapper with no command after it (`gdb`, `env`) is the program itself

    def result(word: str, program: str, args: list[str], dynamic: bool = False) -> list[Command]:
        # An AWS program whose arguments come from stdin (xargs) or from variables ("$@") is checked as text too.
        opaque = program in AWS_PROGRAMS and (fed or any(set(arg) & DYNAMIC_CHARS for arg in args))
        return [(word, program, args, dynamic or opaque, redirects)]

    while i < len(words):
        word = words[i]
        i += 1
        if ASSIGNMENT_RE.match(word) or not word or word in KEYWORDS:
            continue
        if word == "function":
            i += 1  # the function's name; its body follows as ordinary commands
            continue
        if word.startswith("=") and len(word) > 1:  # zsh: `=aws` runs the aws found on PATH
            word = word[1:]
        if set(word) & DYNAMIC_CHARS:  # `$cmd`, `{aws,configure,…}`, `` `echo aws` ``: built at run time
            return result(word, "", words[i:], True)
        program = _program(word)
        if GLOB_CHARS & set(program):  # `/usr/local/bin/aw?`: the shell picks the matching file
            import fnmatch
            program = next((p for p in sorted(GUARDED_PROGRAMS) if fnmatch.fnmatch(p, program)), program)
        if PYTHON_RE.match(program) or program in INTERPRETERS:
            while i < len(words) and words[i].startswith("-") and words[i] not in ("-m", "-c", "-e", "-E"):
                i += 1
            if words[i:i + 1] == ["-m"] and i + 1 < len(words) and words[i + 1] in ("awscli", "rolehop"):
                program = "aws" if words[i + 1] == "awscli" else "rolehop"
                i += 2
            elif words[i:i + 1] in (["-c"], ["-e"], ["-E"]):  # inline code: only its text can be checked
                return result(word, program, words[i:], True)
        if program in AWS_PROGRAMS or program in MAYBE_PROGRAMS or PYTHON_RE.match(program) or program in INTERPRETERS \
                or word.startswith("./") or program.endswith(".sh"):
            return result(word, program, words[i:])
        if program == "eval":
            return _parse(" ".join(words[i:]), depth + 1)
        if program in ("source", "."):
            return result(word, program, words[i:], True)  # runs a file, or stdin with a here-document
        if program in ("script", "flock", "su", "runuser") and ("-c" in words[i:] or "--command" in words[i:]):
            k = next(k for k in range(i, len(words)) if words[k] in ("-c", "--command"))  # script FILE -c CMD
            return _parse(words[k + 1], depth + 1) if k + 1 < len(words) else [UNKNOWN]
        if program == "trap" and i < len(words):  # trap 'command' SIGNAL
            return _parse(words[i], depth + 1)
        if program == "rolehop" and "run" in words[i:] and "--" in words[i:]:  # rolehop run … -- COMMAND
            k = words.index("--", i)
            return result(word, program, words[i:k]) + _command(words[k + 1:], [], [], depth + 1)
        if program in SHELLS:
            while i < len(words) and words[i].startswith(("-", "+")):
                option = words[i]
                i += 1
                if option in SHELL_VALUE_OPTIONS:  # bash -O extglob, -o pipefail, --rcfile FILE
                    i += 1
                elif not option.startswith("--") and "c" in option:  # -c, -lc, -ec, script -qc
                    return _parse(words[i], depth + 1) if i < len(words) else [UNKNOWN]
            if i < len(words):                                     # bash script.sh
                return result(words[i], _program(words[i]), words[i + 1:])
            ran = [c for text in here for c in _parse(text, depth + 1)]
            return ran or result(word, program, [], True)          # a shell reading commands from stdin
        if program == "find":
            for k in range(i, len(words)):
                if words[k] in ("-exec", "-execdir", "-ok", "-okdir"):
                    return result(word, program, words[i:k]) + _command(words[k + 1:], [], [], depth + 1)
            return result(word, program, words[i:])
        if program == "env" and words[i:i + 1] in (["-S"], ["--split-string"]) and i + 1 < len(words):
            return _parse(words[i + 1], depth + 1)
        if program in DEFERRED:  # tmux, screen, at…: run a command later, given as text
            return result(word, program, words[i:], True)
        if program in ("sudo", "doas") and words[i:] in (["-s"], ["-i"], ["--shell"], ["--login"]):
            return result(word, "bash", [], True)  # `sudo -s`: an interactive root shell
        if program in WRAPPERS:
            if program == "command" and words[i:i + 1] in (["-v"], ["-V"]):  # only asks where the program is
                return []
            wrapped, fed = True, fed or program in FED_BY_STDIN
            alone = alone or result(word, program, words[i:])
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
        return result(word, program, words[i:])
    return alone or ([("", "", [], False, redirects)] if redirects else [])


def _too_big(cmd: str) -> bool:
    """Too long, or too many commands, to parse within the hook's timeout: then only the text is searched."""
    # Separators and substitutions each start a command; every eval level parses the rest of the line again.
    return (len(cmd) > MAX_COMMAND or sum(map(cmd.count, ";&|\n(`")) > MAX_SEGMENTS
            or cmd.count("eval") > MAX_EVALS)


def commands(cmd: str) -> list[tuple[str, str, list[str]]]:
    """The programs a shell command line runs: (word as written, program name, its arguments), one per command.

    It resolves quotes and escapes, and looks through wrappers, runners, `bash -c`, `eval`, `find -exec`, `$(…)`, here-
    strings and here-documents fed to a shell. This is a heuristic, not a shell: it is never used to run anything.
    """
    return [(word, program, args) for word, program, args, _dynamic, _redirects in _parse(cmd[:MAX_COMMAND])]


def aws_use(cmd: str) -> str:
    """Whether a shell command uses AWS: "aws" (it does), "maybe" (it can, e.g. a script) or "" (no reason to think so).

    Only the programs it runs count, so `grep aws notes.txt` does not. It decides whether an expiry message in the
    output is worth reporting.
    """
    if "AWS_PROFILE=" in cmd:
        return "aws"
    if _too_big(cmd[:MAX_COMMAND]):  # longer ones are cut, as commands() does
        return "maybe" if re.search(r"\baws\b|\.sh\b|python|\./", cmd) else ""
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
SECRET_KEY_RE = re.compile(r"secret|token|access_key", re.I)          # `aws configure get <key>` that prints one
DEBUG_FLAGS = {"--d", "--de", "--deb", "--debu", "--debug"}           # the aws CLI accepts unambiguous prefixes
AWS_CREDENTIAL_COMMANDS = {("configure", "export-credentials"), ("sso", "get-role-credentials"),
                           ("iam", "create-access-key"), ("sts", "assume-role"), ("sts", "assume-role-with-saml"),
                           ("sts", "assume-role-with-web-identity"), ("sts", "get-session-token"),
                           ("sts", "get-federation-token"), ("cognito-identity", "get-credentials-for-identity"),
                           ("sts", "assume-root"), ("iam", "create-service-specific-credential"),
                           ("iam", "create-login-profile"), ("iam", "update-login-profile"),
                           ("iam", "reset-service-specific-credential"), ("history", "show")}  # history: if cli_history is on
AWS_LOGIN_COMMANDS = {("sso", "login"), ("configure", "sso"), ("configure", "sso-session"), ("login",)}
AWS_CONFIG_COMMANDS = {("configure", "set"), ("configure", "import"), ("configure", "add-model")}
# Variables that point AWS tools at another server, configuration or model: they would receive or redirect the token.
AWS_REDIRECT_VARS = r"AWS_ENDPOINT_URL\w*|AWS_CA_BUNDLE|AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|AWS_DATA_PATH"
CA_VARS = r"SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS"  # trust another certificate
REDIRECT_ASSIGN_RE = re.compile(rf"(?<![\w$])({AWS_REDIRECT_VARS})=([^\s;&|]+)")
REDIRECT_NAME_RE = re.compile(rf"^(?:{AWS_REDIRECT_VARS})$")
CA_RE = re.compile(rf"(?<![\w$])(?:{CA_VARS})(?:=|$)")
SSO_ENDPOINT_VARS = {"AWS_ENDPOINT_URL_SSO", "AWS_ENDPOINT_URL_SSO_OIDC", "AWS_ENDPOINT_URL_STS"}  # never exempt
UNSETTERS = {"unset", "-u", "--unset", "printenv"}  # naming a variable to remove or show it is safe
DIRENV_APPROVE = {"allow", "permit", "grant", "edit"}
# Files whose change would switch the guard off, change what runs in every later command, or approve an .envrc.
SELF_FILES_RE = re.compile(r"\.claude/settings(?:\.local)?\.json|\.claude/rules/|\.claude/\.rolehop-deny\.json"
                           r"|\.codex/hooks\.json|\.codex/config\.toml|\.codex/AGENTS\.md|\.gemini/settings\.json"
                           r"|\.gemini/GEMINI\.md|\.qwen/settings\.json|\.qwen/QWEN\.md|\.copilot/hooks/"
                           r"|\.copilot/copilot-instructions\.md|\.kiro/steering/|\.config/(?:opencode|amp)/AGENTS\.md"
                           r"|\.pi/agent/AGENTS\.md|\.devin/global_rules\.md|\.local/state/rolehop/"
                           r"|\.local/bin/(?:rolehop|awslogin)\b|/uv/tools/rolehop/|/pipx/venvs/rolehop/|site-packages/rolehop/"
                           r"|(?:^|/)\.(?:zshenv|zshrc|zprofile|zlogin|bashrc|bash_profile|bash_login|profile)$"
                           r"|\.config/fish/|CLAUDE_ENV_FILE|BASH_ENV|direnv/allow/|direnv/direnv\.toml|direnvrc")
SELF_DIR_RE = re.compile(r"(?:^|/)\.(?:claude|codex|gemini|qwen|copilot|kiro)/*$")
REMOVERS = {"rm", "rmdir", "unlink", "mv", "trash", "chmod", "chown", "shred", "truncate"}
INSTALLERS = {"uv", "pipx", "pip", "pip3"}
GIT_READS = {"diff", "log", "show", "status", "blame", "grep", "add", "ls-files", "cat-file", "whatchanged"}
CONFIG_READERS = {"cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ag", "diff", "cmp", "wc", "bat",
                  "jq", "view", "md5sum", "sha256sum", "ls", "stat", "file", "echo", "printf"}  # not sort -o, uniq OUT
COPIERS = {"cp", "rsync", "scp", "install"}  # a file is only read unless it is the last argument
TEXT_PROGRAMS = {"echo", "printf"}           # print their arguments: a path there is text, not a file read
SEARCHERS = {"grep", "egrep", "fgrep", "rg", "ag", "ack"}  # their patterns are text (their paths are still checked)
MESSAGE_OPTIONS = {"-m", "--message", "--body", "--title", "-t", "-b", "--notes", "--subject", "-S", "-G", "--grep"}
MESSAGE_PROGRAMS = {"git", "gh", "glab", "jj", "hg"}
READ_SAFE = {"ls", "stat", "cd", "pushd", "test", "["}  # look at names, never at contents (du can: --files0-from)
GLOB_CHARS = set("*?[")
AWS_NAMES = {"sso", "cli", "credentials", "config"}  # what follows a .aws folder
# Options that set the working directory of the command they run (`env -C ~/.aws cat credentials`, `tar -C`).
DIR_OPTIONS = {"-C", "--chdir", "--directory", "--cwd", "-D", "--working-directory"}
# With the working directory unknown (`cd -`, `cd "$d"`, CDPATH), these relative names may still be protected files.
PROTECTED_RELATIVE_RE = re.compile(r"^(?:\./)*(?:(?:sso|cli|cache|rules|allow)(?:/|$)|credentials$|settings(?:\.local)?\.json$"
                                   r"|hooks\.json$|config\.toml$|\.rolehop-deny\.json$|rolehop$|awslogin$|\.z?sh(?:env|rc)$"
                                   r"|\.bashrc$|\.profile$)")
ASSIGNERS = {"export", "declare", "typeset", "local", "readonly"}
HOME_PREFIX_RE = re.compile(r"^(?:~[\w.-]*|\$HOME|\$\{HOME[^}]*\})(?=/|$)")
PATH_SPLIT_RE = re.compile(r"[\s'\"(),=:<>]+")
DEFAULT_RE = re.compile(r"\$\{[^{}$:+=?-]*:?[-+=?]([^{}]*)\}")  # ${x:-word}: the shell may use word
ESCAPE_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{1,3}))")  # $'\x65' and the like
NORMALIZE_RE = re.compile(r"\$\{[^{}]*\}|\$\(\s*\)|\$(?=['\"])|['\"\\`]")
DYNAMIC_TEXT_RE = re.compile(r"\$\(|`|\$\{|\$['\"]|<\(|>\(|\beval\b|\bsource\b|(?:^|[\s;&|])\.\s|\{[^{}\s]*,")
# What the text of a command may not contain, wherever it appears (quotes, escapes and ${x:-…} resolved first).
SECRET_TEXT_RE = re.compile(r"export-credentials|get-role-credentials|configure\s+get\s+\S*(?:secret|token|access_key)"
                            r"|(?:^|\s)--d(?:e|eb|ebu|ebug)?\b|\.aws/+(?:\./)*(?:sso|cli|credentials)|\bsso\s+login\b"
                            r"|\bconfigure\s+(?:sso|set|import)\b|\baws\s+login\b|\bawslogin\b|\brolehop\b(?:(?!\brolehop\b)[^;&|\n])*\blogin\b"
                            r"|\bdirenv\s+(?:allow|permit|grant|edit)\b|create-access-key|\bassume-role|get-session-token"
                            r"|get-federation-token|get-credentials-for-identity|assume-root|create-service-specific-credential"
                            r"|\bhistory\s+show\b|create-login-profile|update-login-profile|reset-service-specific-credential"
                            r"|\brolehop\s+(?:agent\s+uninstall|uninstall|hook|_mark)\b")
SUSPICIOUS_RE = re.compile(r"aws|rolehop|direnv|login|ENDPOINT|_CA_|SSL_CERT|\.claude|\.codex|history|\.a[^/\s.]*/"
                           r"|\.[?*\[]", re.I)
# Files rolehop protects, as plain text: commands too big to parse are blocked when they mention one.
PROTECTED_TEXT_RE = re.compile(r"\.(?:zshenv|zshrc|zprofile|zlogin|bashrc|bash_profile|bash_login|profile)\b|\.config/fish"
                               r"|\.(?:gemini|qwen|copilot|kiro|devin|pi)/|\.local/(?:state|bin)/|AGENTS\.md|BASH_ENV"
                               r"|CLAUDE_ENV_FILE|site-packages|uv/tools|pipx")
INTERACTIVE = SHELLS | INTERPRETERS | {"ipython", "irb", "pwsh", "powershell", "ssh", "mosh", "telnet", "tmux", "screen",
                                       "sqlite3", "psql", "mysql"}
EDITORS = {"vim", "vi", "nvim", "emacs", "nano", "less", "more", "gdb", "lldb", "rlwrap"}  # interactive even with a file

CREDENTIALS = "it prints or creates AWS credentials"
DEBUG = "aws --debug prints every request header, including the SSO token and credentials"
CACHE = "it reads the AWS CLI's cached SSO tokens or credentials"
CONFIG = "it changes ~/.aws/config, which could point AWS tools at another server"
LOGIN = "signing in needs the user in the browser"
REDIRECT = "it points AWS tools at another server, configuration or certificate, which could send the SSO token elsewhere"
SELF = "it changes the agent's hooks, rules or permissions, or rolehop's own state"
OPAQUE = "it builds part of the command at run time, so rolehop cannot check it"
VARIABLE = "it puts a protected path in a variable or option, which hides what the command does with it"
TOO_LONG = "it is too long to check"
INTERACTIVE_REASON = "it starts an interactive program whose input rolehop cannot check"
UNCHECKED = "rolehop could not check it"


def _home() -> str:
    return os.path.expanduser("~")


def _aws_part(path: str) -> list[str] | None:
    """The path components after an .aws folder (globs like `.a*` included), or None if the path has no .aws folder."""
    import fnmatch
    import posixpath
    parts = posixpath.normpath(path).split("/")
    for k, part in enumerate(parts):
        if part == ".aws":
            return parts[k + 1:]
        if not part.startswith("."):
            continue
        # `~/.a*`, `~/.a[[:alpha:]]s` (fnmatch has no POSIX classes: each stands for one character). Only right in the
        # home folder: `sed 's/.*/x/'` has a `.*` part too.
        if GLOB_CHARS & set(part) and fnmatch.fnmatch(".aws", re.sub(r"\[\[:\w+:\]\]", "?", part)) and (
                k == 0 or "/".join(parts[:k]) in (_home(), "~", "$HOME", "${HOME}", ".")):
            return parts[k + 1:]
        # `.{aws,x}`, `.a$x'ws'`, `.$d`: built at run time, anywhere in the path; an AWS name after it gives it away.
        if set(part) & DYNAMIC_CHARS and parts[k + 1:k + 2] and parts[k + 1] in AWS_NAMES:
            return parts[k + 1:]
    return None


def _is_config(rest: list[str]) -> bool:
    return len(rest) == 1 and re.fullmatch(r"config(\.bak-[\w.-]+)?", rest[0]) is not None


def _expand(word: str, home: str, cwd: str | None) -> str | None:
    """The absolute path a word names, as far as it can be told; None for options and plain words without a folder."""
    import posixpath
    word = HOME_PREFIX_RE.sub(home, word, count=1)
    if word.startswith("/"):
        return word
    if cwd is not None and not word.startswith(("-", "$")):  # cwd may be relative ("" or ".claude") after a `cd`
        return posixpath.join(cwd, word)
    return None


def _normalized(text: str) -> str:
    """Text as the shell could end up running it: `${x:-word}` keeps word, `$'\\x65'` is decoded, quotes go."""
    def decode(match: re.Match) -> str:
        hexa, uni, octal = match.groups()
        try:
            return chr(int(hexa or uni, 16) if (hexa or uni) else int(octal, 8))
        except ValueError:
            return ""
    return NORMALIZE_RE.sub("", ESCAPE_RE.sub(decode, DEFAULT_RE.sub(lambda m: m.group(1), text)))


def _candidates(word: str) -> list[str]:
    """Pieces of a word that look like paths with a dot folder (even inside a Python one-liner). Linear time."""
    return [piece for piece in PATH_SPLIT_RE.split(word) if "/." in piece or piece.startswith(".")]


def _home_dynamic(word: str) -> bool:
    """A path in the home folder whose first part is built at run time (`~/$d/x`, `~/.a${x}ws`, `~/.{aws,x}`)."""
    match = HOME_PREFIX_RE.match(word)
    if not match:
        return False
    first = word[match.end():].lstrip("/").split("/", 1)[0]
    return bool(first) and bool(set(first) & (DYNAMIC_CHARS | {"{"})) and (first.startswith((".", "$", "{")))


BRACE_RE = re.compile(r"\{[^{}\"':\s]*,[^{}\"':\s]*\}")  # brace expansion, not JSON ('{"a": 1, "b": 2}' has quotes)


def _built(word: str) -> bool:
    """A word the shell builds at run time: variables, substitutions, globs or brace expansion."""
    return bool(set(word) & (DYNAMIC_CHARS | GLOB_CHARS)) or bool(BRACE_RE.search(word))


def _assignments(tokens: list[str]) -> list[tuple[str, str]]:
    """The variables a command line sets: `x=1 cmd`, `export x=1`, `declare -x x=1` (not `echo x=1`). Linear."""
    found: list[tuple[str, str]] = []
    start, assigner = True, False
    for tok in tokens:
        if tok and set(tok) <= SEPARATOR_CHARS:
            start, assigner = True, False
        elif (start or assigner) and ASSIGNMENT_RE.match(tok):
            name, _sep, value = tok.partition("=")
            found.append((name, value))
        elif start and tok in ASSIGNERS:
            start, assigner = False, True
        elif not (assigner and tok.startswith("-")):
            start = assigner = False
    return found


def _protected_dir(path: str) -> bool:
    """A folder an agent must not work in through an option: ~/.aws, the agents' settings, rolehop's install."""
    import posixpath
    path = posixpath.normpath(path)
    return (_aws_part(path) is not None or bool(SELF_DIR_RE.search(path)) or path.endswith("/.local/bin")
            or bool(SELF_FILES_RE.search(path + "/")))


def _hidden_path(value: str, home: str, cwd: str | None) -> str | None:
    """Why a variable's value must not be set: it names ~/.aws or a protected file, hiding it from the checks."""
    if _home_dynamic(value):
        return CACHE
    if not (value.startswith("/") or HOME_PREFIX_RE.match(value)):
        return None
    full = _expand(value, home, cwd) or value
    return VARIABLE if _aws_part(full) is not None or SELF_FILES_RE.search(full) or _protected_dir(full) else None


def guard_reason(cmd: str, cwd: str | None = None, interactive: bool = False) -> str | None:
    """Why the agent must not run this command, or None. Deny rules miss wrappers and options; this does not."""
    import os
    import posixpath
    if _too_big(cmd):  # parsing could exceed the hook's timeout, and agents run the command then
        return TOO_LONG if SUSPICIOUS_RE.search(cmd) or PROTECTED_TEXT_RE.search(cmd) else None
    home = os.path.expanduser("~")
    unclosed: list[bool] = []
    clean = _preprocess(cmd, unclosed)
    tokens = _tokens(clean)
    parsed = _parse(clean, tokens=tokens)  # one preprocessing and one tokenizing pass, shared
    if unclosed and SUSPICIOUS_RE.search(cmd):  # an unclosed quote: the shell may read the rest differently
        return UNCHECKED
    if interactive and CODEX_STDIN_RE.search(clean):
        return INTERACTIVE_REASON
    plain = not re.search(r"`|\$\(|\$_|\bxargs\b", clean)  # `ls` only reveals names when nothing reuses its output
    piped = any("|" in t for t in tokens if set(t) <= SEPARATOR_CHARS)
    programs = {program for _w, program, _a, _d, _r in parsed}

    def runs(word: str, program: str) -> bool:
        return (program in AWS_PROGRAMS | MAYBE_PROGRAMS | INTERPRETERS or bool(PYTHON_RE.match(program))
                or program.endswith(".sh") or word.startswith("./"))
    runs_code = any(runs(word, program) for word, program, _a, _d, _r in parsed)
    assignments = _assignments(tokens)
    # LocalStack and similar fakes: only an `aws` call that signs with dummy keys (or not at all) and names no profile
    # (`--profile` makes the CLI use the SSO profile even with keys in the environment). Decided per call.
    keys = any(name == "AWS_ACCESS_KEY_ID" and value for name, value in assignments)
    aws_calls = [args for _w, program, args, _d, _r in parsed if program == "aws"]
    static_keys = bool(aws_calls) and not any(runs(w, p) and p != "aws" for w, p, _a, _d, _r in parsed) and all(
        (keys or "--no-sign-request" in args) and not any(a == "--profile" or a.startswith("--profile=") for a in args)
        for args in aws_calls)
    search_only = bool(programs) and programs <= SEARCHERS | CONFIG_READERS | {"git"}  # `grep -rn AWS_CA_BUNDLE src`
    for _name, value in assignments:  # `f=~/.aws/credentials; cat $f`, `D=--debug; aws … $D`
        hidden = _hidden_path(value, home, cwd)
        if hidden:
            return hidden
        if "aws" in programs and value.startswith("-") and value.lstrip("-") in ("d", "de", "deb", "debu", "debug"):
            return DEBUG
        if SECRET_TEXT_RE.search(value):
            return OPAQUE
    cdpath = any(name == "CDPATH" for name, _v in assignments)
    for k, token in enumerate(tokens):  # `env -C ~/.aws cat credentials`, `uv run --directory ~/.aws …`, `tar -C`
        option, _sep, value = token.partition("=")
        if option in DIR_OPTIONS and (value or k + 1 < len(tokens)):
            directory = _expand(value or tokens[k + 1], home, cwd)
            if directory and _protected_dir(directory):
                return VARIABLE
    for k, token in enumerate(tokens):  # variables, in any word: `export AWS_ENDPOINT_URL""_SSO=…`, `>> ~/.zshenv`
        named = (k == 0 or tokens[k - 1] not in UNSETTERS) and not search_only
        for name, _value in REDIRECT_ASSIGN_RE.findall(token):
            # LocalStack and similar fakes use static dummy keys (or no signing at all): then SSO is not involved.
            if name in SSO_ENDPOINT_VARS or not (name.startswith("AWS_ENDPOINT_URL") and static_keys):
                return REDIRECT
        if named and (REDIRECT_NAME_RE.match(token) or (runs_code and CA_RE.search(token))):
            return REDIRECT
    text: list[str] = []  # the words that are commands, for the text check (not messages, echo or search patterns)
    unknown = False       # the working directory cannot be told (`cd -`, `cd "$d"`, CDPATH)
    for word, program, args, _dynamic, redirects in parsed:
        for op, target in redirects:
            if op == "<<<":  # a here-string's text can become a file name: `xargs cat <<< ~/.aws/credentials`
                full = _expand(target, home, cwd) or target
                rest = _aws_part(full)
                if rest is not None and not _is_config(rest):
                    return CACHE
                if SELF_FILES_RE.search(full):
                    return SELF
                continue
            if op in ("<<", "<<-"):
                continue
            path = _expand(target, home, cwd) or target
            rest = _aws_part(path) if ".a" in path else None
            if ">" in op and (rest is not None or SELF_FILES_RE.search(path)):
                return CONFIG if rest is not None else SELF
            if rest is not None and not _is_config(rest):
                return CACHE
        if program in ("cd", "pushd"):
            targets = [a for a in args if a == "-" or not a.startswith("-")]  # skips -P, -L, -e, --
            dest = targets[0] if targets else None
            if dest is None:
                cwd, unknown = home, False
            elif set(dest) & DYNAMIC_CHARS and ".aws" in _normalized(dest):
                cwd, unknown = posixpath.join(home, ".aws"), False
            elif dest == "-" or set(dest) & (DYNAMIC_CHARS | GLOB_CHARS) or (
                    cdpath and not dest.startswith(("/", "~", "."))):
                unknown = True
            elif not (unknown and not dest.startswith(("/", "~"))):
                target_dir = _expand(dest, home, cwd if cwd is not None else "")
                cwd, unknown = (posixpath.normpath(target_dir) if target_dir else cwd), False
            continue
        safe = program in READ_SAFE and plain
        positionals = [a for a in args if not a.startswith("-")]
        git_reads = program == "git" and bool(positionals) and positionals[0] in GIT_READS
        reads = program in CONFIG_READERS or git_reads
        scan = [word, *args]
        if program in MESSAGE_PROGRAMS:  # commit messages, PR bodies and log searches are text
            scan = [a for n, a in enumerate(scan) if not (n and scan[n - 1] in MESSAGE_OPTIONS)]
        if not (program in TEXT_PROGRAMS or program in SEARCHERS or safe):
            text.append(" ".join(scan))
        if program in TEXT_PROGRAMS and (not plain or piped or (program == "printf" and "-v" in args)):
            for arg in args:  # printed text that becomes a file name: `echo ~/.aws/credentials | xargs cat`
                full = _expand(arg, home, cwd) or arg
                rest = _aws_part(full)
                if rest is not None and not _is_config(rest):
                    return CACHE
                if SELF_FILES_RE.search(full):
                    return SELF
        for arg in scan if program not in TEXT_PROGRAMS else []:
            if unknown and not arg.startswith(("/", "~", "-", "$")) and PROTECTED_RELATIVE_RE.match(arg):
                if re.match(r"(?:\./)*(?:sso|cli|cache|credentials)", arg):
                    if not safe:
                        return CACHE
                elif not (reads or (program in COPIERS and positionals and arg != positionals[-1])):
                    return SELF
            if not safe and _home_dynamic(arg):
                return CACHE
            full = _expand(arg, home, cwd) or arg
            copied_from = program in COPIERS and bool(positionals) and arg != positionals[-1]
            if SELF_FILES_RE.search(full) and not (reads or copied_from):
                return SELF
            if program in REMOVERS and SELF_DIR_RE.search(full):
                return SELF
            # The whole path too: `_candidates` splits at `:`, which `[[:alpha:]]` contains.
            pieces = _candidates(arg) + ([full] if (cwd is not None and not arg.startswith("-")) or full.startswith("/")
                                         else [])
            for piece in pieces:
                rest = _aws_part(_expand(piece, home, cwd) or piece)
                if rest is None:
                    continue
                if _is_config(rest):
                    if not (reads or copied_from) and program not in AWS_PROGRAMS:
                        return CONFIG
                elif not safe and program not in AWS_PROGRAMS:
                    return CACHE
        if program in INSTALLERS and "rolehop" in " ".join(args) and set(args) & {"install", "uninstall", "reinstall",
                                                                                    "upgrade"}:
            return SELF
        if interactive and _interactive(word, program, args, positionals, redirects):
            return INTERACTIVE_REASON
        if program == "aws":
            if any(arg in DEBUG_FLAGS or arg.startswith("--debug=") for arg in args):
                return DEBUG
            words = _positionals(args, AWS_VALUE_OPTIONS)
            # `aws sso $l`, `aws configure export-$c`, `aws {--debug,sts} …`, `-$x`: the subcommand or an option is
            # chosen at run time.
            if any(_built(w) for w in words[:2]) or any(BRACE_RE.search(a) or a.startswith(("-$", "--$", "-`")) for a in args):
                return OPAQUE
            if words == ["configure"]:  # prompts for keys and region, and writes them (stdin can answer)
                return CONFIG
            pairs = set(zip(words, words[1:], strict=False))  # anywhere: an unknown option can push the subcommand further
            if pairs & AWS_CREDENTIAL_COMMANDS:
                return CREDENTIALS
            if ("configure", "get") in pairs and any(SECRET_KEY_RE.search(w) for w in words[words.index("get"):]):
                return CREDENTIALS
            if pairs & AWS_LOGIN_COMMANDS or words[:1] == ["login"]:
                return LOGIN
            if pairs & AWS_CONFIG_COMMANDS:
                return CONFIG
        elif program == "rolehop":
            words = _positionals(args, ROLEHOP_VALUE_OPTIONS)
            if words[:1] and _built(words[0]):
                return OPAQUE
            if words[:1] == ["login"] or (words[:1] in (["run"], ["refresh"]) and "--login" in args):
                return LOGIN
            if words[:1] in (["_mark"], ["hook"], ["uninstall"]) or words[:2] == ["agent", "uninstall"]:
                return SELF
        elif program == "awslogin":
            return LOGIN
        elif program == "direnv" and args[:1] and (args[0] in DIRENV_APPROVE or _built(args[0])):
            return "only the user approves .envrc files"
    if SECRET_TEXT_RE.search(_normalized(" ; ".join(text))):  # whatever the syntax, these never appear in a command
        return OPAQUE
    if (any(dynamic for _w, _p, _a, dynamic, _r in parsed) or DYNAMIC_TEXT_RE.search(clean)) \
            and SECRET_TEXT_RE.search(_normalized(clean)):
        return OPAQUE
    return None


def _interactive(word: str, program: str, args: list[str], positionals: list[str],
                 redirects: list[tuple[str, str]]) -> bool:
    """A program that waits for typed input (Codex can type into it later, without any hook)."""
    if program in ("source", ".") and args[:1] in (["/dev/stdin"], ["/dev/fd/0"], ["-"]) and not redirects:
        return True
    if redirects or program in DEFERRED and args:
        return False
    if program in EDITORS or word == "/dev/stdin" or (program == "aws" and "--cli-auto-prompt" in args):
        return True
    if program in ("ssh", "mosh", "telnet"):
        return len(positionals) <= 1
    return (program in INTERACTIVE or bool(PYTHON_RE.match(program))) and not positionals


def paths_local(value: str) -> bool:
    from rolehop import paths
    return paths.is_local_url(value)


def edit_reason(data: dict, cwd: str | None) -> str | None:
    """Why a file edit (Claude Code's Edit/Write, Codex's apply_patch) must not happen, or None."""
    import os
    home = os.path.expanduser("~")
    tool_input = data.get("tool_input")
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    paths = [v for k in ("file_path", "notebook_path", "path") if isinstance(v := tool_input.get(k), str) and v]
    for value in tool_input.values():  # apply_patch: `*** Update File: x`, `*** Move to: y` in the patch text
        if isinstance(value, str):
            paths += [a or b for a, b in PATCH_FILE_RE.findall(value)]
    for path in paths:
        full = _expand(path.strip(), home, cwd if cwd is not None else "") or path
        rest = _aws_part(full)
        if rest is not None:
            return CONFIG if _is_config(rest) else CACHE
        if SELF_FILES_RE.search(full) or _protected_dir(full):
            return SELF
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
    cwd = _get(data, ("cwd",), ("tool_input", "workdir"), ("tool_input", "cwd")) or None
    if tool in EDIT_TOOLS:
        try:
            reason = edit_reason(data, cwd)
        except Exception:  # noqa: BLE001 - refuse rather than let an edit through unchecked
            reason = UNCHECKED
        if reason is None:
            return 0
        print(f"rolehop blocked this edit: {reason}. If the user needs this change, ask them to make it themselves.",
              file=sys.stderr)
        return 2
    if tool and tool not in SHELL_TOOLS:
        return 0
    command = _get(data, *COMMAND_KEYS)
    try:
        reason = guard_reason(command, cwd, interactive=fmt == "codex")
    except Exception:  # noqa: BLE001 - a crash must not become a way through for a sensitive command
        reason = UNCHECKED if SUSPICIOUS_RE.search(command) else None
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
