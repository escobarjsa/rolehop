"""Security invariants. Each section names the threat it covers; docs/reference/security.md lists them all.

These tests are deterministic and run in CI. When one fails, fix the code, not the test: they exist so that a change
(by a person or an AI agent) cannot quietly reopen a hole that was closed on purpose.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shlex
from pathlib import Path

import pytest
from conftest import SAMPLE
from test_wizard_discover import Portal, portal  # noqa: F401  (reused fixture)

from rolehop import agents, awsconfig, config, errors, hooks, session, ui, upgrade
from rolehop import portal as portal_api

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "rolehop"
TOKEN = "FAKE-TOKEN"  # the fake SSO access token the portal fixture serves


def all_text_under(folder: Path, skip: Path) -> str:
    """Every readable file under a folder, except one subfolder (where the token legitimately lives)."""
    chunks = []
    for path in folder.rglob("*"):
        if path.is_file() and skip not in path.parents:
            chunks.append(path.read_bytes().decode("utf-8", "replace"))
    return "\n".join(chunks)


# ==================== 1. The SSO token never leaves memory
@pytest.mark.parametrize("command", [["-v", "discover", "acme"], ["-v", "refresh", "--dry-run"],
                                     ["-v", "doctor", "--json"]])
def test_sso_token_never_reaches_output_or_files(portal, capsys, command):  # noqa: F811
    """Threat: the access token ends up in a terminal, a log an agent reads, or a file. Debug output included."""
    cli, p = portal
    p.orgs.write_text(SAMPLE)
    cli.main(["sync", "--quiet"])
    cli.main(command)
    captured = capsys.readouterr()
    assert TOKEN not in captured.out + captured.err
    assert TOKEN not in all_text_under(p.tmp, skip=p.cache)


def test_portal_errors_never_include_the_token(env, monkeypatch):
    import urllib.error
    import urllib.request

    def reject(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 500, f"server echoed {TOKEN}", None, None)  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda self, req, *a, **kw: reject(req, None))
    with pytest.raises(errors.PortalError) as exc:
        portal_api.portal_get("us-east-1", "/assignment/accounts", TOKEN, {})
    assert TOKEN not in str(exc.value)


# ==================== 2. Environment variables cannot redirect secrets or code
@pytest.mark.parametrize("variable", ["ROLEHOP_PORTAL_ENDPOINT", "AWSORG_PORTAL_ENDPOINT"])
@pytest.mark.parametrize("endpoint", ["https://attacker.example", "http://attacker.example", "file:///etc/passwd",
                                      "http://127.0.0.1.attacker.example", "http://localhost@attacker.example",
                                      "http://localhost:99999"])
def test_portal_endpoint_override_cannot_send_the_token_elsewhere(env, monkeypatch, variable, endpoint):
    """Threat: a repository's .envrc (loaded by direnv) points the portal at a server that collects the bearer token.

    The override exists for the test suite: only a local address is accepted. Nothing is sent otherwise.
    """
    monkeypatch.setenv(variable, endpoint)
    with pytest.raises(errors.PortalError, match="ROLEHOP_PORTAL_ENDPOINT"):
        portal_api.portal_get("us-east-1", "/assignment/accounts", TOKEN, {})


@pytest.mark.parametrize("url", ["https://attacker.example/latest", "file:///tmp/latest.json", "http://attacker.example/x"])
def test_release_feed_override_cannot_point_elsewhere(monkeypatch, url):
    """Threat: `rolehop upgrade` installs whatever a redirected release feed offers; its checksums would match too."""
    monkeypatch.setenv("ROLEHOP_RELEASES_URL", url)
    with pytest.raises(upgrade.VerificationError):
        upgrade.latest_release()


@pytest.mark.parametrize("change", [
    {"name": "../../../.bashrc"},
    {"name": "rolehop-9.9.9-py3-none-any.whl/../../x.whl"},
    {"name": "evil-9.9.9-py3-none-any.whl"},
    {"browser_download_url": "https://attacker.example/rolehop-9.9.9-py3-none-any.whl"},
    {"browser_download_url": "http://github.com/escobarjsa/rolehop/releases/download/v9.9.9/rolehop-9.9.9-py3-none-any.whl"},
    {"name": "/home/victim/rolehop-9.9.9-py3-none-any.whl"},
    {"browser_download_url": "file:///tmp/rolehop-9.9.9-py3-none-any.whl"},
])
def test_upgrade_accepts_only_this_projects_wheels(monkeypatch, change):
    """Threat: release metadata names a file outside the download folder, another package, or another host."""
    asset = {"name": "rolehop-9.9.9-py3-none-any.whl", "digest": "sha256:" + "0" * 64,
             "browser_download_url": f"{upgrade.DOWNLOADS}v9.9.9/rolehop-9.9.9-py3-none-any.whl"} | change
    feed = {"tag_name": "v9.9.9", "html_url": "https://github.com/escobarjsa/rolehop/releases/tag/v9.9.9", "assets": [asset]}
    monkeypatch.setattr(upgrade, "_get", lambda url, accept="": json.dumps(feed).encode())
    with pytest.raises(upgrade.VerificationError):
        upgrade.latest_release()


def test_upgrade_accepts_the_real_release_layout(monkeypatch):
    name = "rolehop-9.9.9-py3-none-any.whl"
    feed = {"tag_name": "v9.9.9", "html_url": "https://github.com/escobarjsa/rolehop/releases/tag/v9.9.9", "assets": [
        {"name": name, "digest": "sha256:" + "a" * 64, "browser_download_url": f"{upgrade.DOWNLOADS}v9.9.9/{name}"},
        {"name": "SHA256SUMS", "browser_download_url": f"{upgrade.DOWNLOADS}v9.9.9/SHA256SUMS"}]}
    monkeypatch.setattr(upgrade, "_get", lambda url, accept="": json.dumps(feed).encode())
    assert upgrade.latest_release()["wheel_name"] == name


# ==================== 3. Nothing can be injected into the files rolehop writes
PAYLOADS = ["x\n", "x\n[profile evil]", "x\r[profile evil]", "x]\n[default", "x # comment", "x ; comment", "x\x00y", "x\x1b[2Jy",
            "x\x7fy", "x y", "x\u2028[profile evil]", "x\u0085y", "x\ty"]
FIELDS = {  # where each field lives in orgs.toml
    "org name": lambda o, v: o.__setitem__("name", v),
    "start_url": lambda o, v: o.__setitem__("start_url", "https://acme.awsapps.com/" + v),
    "sso_region": lambda o, v: o.__setitem__("sso_region", v),
    "region": lambda o, v: o.__setitem__("region", v),
    "role alias": lambda o, v: o["roles"].__setitem__(v, "Administrator"),
    "permission set": lambda o, v: o["roles"].__setitem__("admin", v),
    "account name": lambda o, v: o["accounts"][0].__setitem__("name", v),
    "account id": lambda o, v: o["accounts"][0].__setitem__("id", v),
    "account role": lambda o, v: o["accounts"][0].__setitem__("roles", [v]),
    "account region": lambda o, v: o["accounts"][0].__setitem__("region", v),
    "probe_profile": lambda o, v: o.__setitem__("probe_profile", v),
}


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("payload", PAYLOADS)
def test_orgs_toml_values_cannot_inject_into_aws_config(env, field, payload):
    """Threat: a value in orgs.toml (hand-written, or filled from the portal) adds sections or keys to ~/.aws/config,
    or hides control characters in it. Either the file is rejected, or the output has no trace of the payload."""
    import tomllib
    _, p = env
    data = tomllib.loads(SAMPLE)
    FIELDS[field](data["org"][0], payload)
    p.orgs.write_text(config.toml_dump(data["org"]))
    try:
        orgs = config.load_orgs()
    except errors.ConfigError:
        return
    text = "\n".join(awsconfig.render_block(o) for o in orgs)
    assert "evil" not in text and not re.search(r"[\x00-\x08\x0b-\x1f\x7f\u0085\u2028\u2029]", text)
    assert "#" not in text.split(">>>", 1)[1].rsplit("# <<<", 1)[0] and ";" not in text


def test_portal_data_is_never_trusted(portal, monkeypatch, capsys):  # noqa: F811
    """Threat: names returned by the access portal reach the terminal (escape sequences) or the TOML that `discover`
    prints for the user to paste (a quote or newline would add keys)."""
    cli, p = portal
    p.orgs.write_text(SAMPLE)
    monkeypatch.setattr(Portal, "accounts", [
        ("evil\x1b]0;owned\x07\nroles = [\"x\"]", "111111111111", ["Administrator"]),
        ("bad-id", '111"\nhacked = "1', ["Administrator"])])
    assert cli.main(["discover", "acme"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "hacked" not in out
    import tomllib
    body = tomllib.loads("[org]\n" + out.split("\n", 1)[1])  # what the user would paste under [[org]]
    assert [a["id"] for a in body["org"]["accounts"]] == ["111111111111"]


@pytest.mark.parametrize("text", ["\x1b[31mred", "a\x07b", "line\rover", "\x9b31m", "x\u202ey"])
def test_terminal_output_has_no_control_sequences(capsys, text):
    """Threat: any string printed by rolehop (an error from AWS, a name from orgs.toml) moves the cursor, rewrites the
    window title or hides text. Only the colors rolehop adds itself are allowed."""
    ui.echo("✗ " + text)
    ui.item("error", "org", text, "run: " + text)
    ui.hint(text)
    ui.fix(text)
    out = capsys.readouterr().out
    assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", out)


def test_agent_hook_command_is_quoted(monkeypatch):
    """Threat: an install path with spaces or shell characters breaks the hook, or runs something else."""
    monkeypatch.setattr(agents, "rolehop_command", lambda: "/home/Ana María/my tools/$(id)/rolehop")
    command = agents._hook_cmd("claude")
    assert shlex.split(command) == ["/home/Ana María/my tools/$(id)/rolehop", "hook", "post-tool", "--format", "claude"]


# ==================== 4. Files with secrets or settings keep tight permissions
def test_written_files_are_private(sample):
    cli, p = sample
    p.aws.write_text("[default]\nregion = eu-west-1\n")
    p.aws.chmod(0o644)
    assert cli.main(["sync", "--quiet"]) == 0
    config.write_orgs(config.load_orgs())
    assert p.aws.stat().st_mode & 0o777 == 0o600
    assert p.orgs.stat().st_mode & 0o777 == 0o600
    for backup in [*p.aws.parent.glob("aws-config.bak-*"), *p.orgs.parent.glob("orgs.toml.bak-*")]:
        assert backup.stat().st_mode & 0o077 == 0, backup


# ==================== 5. The agent hook can never hang or crash the agent
@pytest.mark.parametrize("payload", ["[" * 100_000, "\xff\xfe binary", '{"tool_input": {"command": ' + '"a" ' * 3 + "}",
                                     json.dumps({"tool_name": "Bash", "tool_input": {"command": "aws " + "a=" * 200_000}}),
                                     json.dumps({"tool_name": "Bash", "tool_input": {"command": "aws s3 ls"},
                                                 "error": "x" * 5_000_000})])
def test_hook_survives_hostile_input(sample, monkeypatch, payload):
    import io
    import sys
    import time

    from rolehop import entry
    monkeypatch.setattr(sys, "argv", ["rolehop", "hook", "post-tool", "--format", "claude"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    start = time.monotonic()
    assert entry.main() == 0
    assert time.monotonic() - start < 5


# ==================== 6. Guardrails for AI agents stay in place
def test_claude_deny_rules_cover_credential_commands():
    """Threat: a refactor drops the rules that stop an agent from printing or copying AWS credentials."""
    for rule in ["Read(~/.aws/**)", "Edit(~/.aws/**)", "Bash(aws configure export-credentials *)",
                 "Bash(aws * configure export-credentials *)", "Bash(aws configure get *)", "Bash(aws * configure get *)",
                 "Bash(aws sso get-role-credentials *)", "Bash(aws * sso get-role-credentials *)", "Bash(aws sso login *)",
                 "Bash(rolehop login *)", "Bash(rolehop * login *)", "Bash(rolehop run * --login *)", "Bash(rolehop _mark *)"]:
        assert rule in agents.CLAUDE_DENY


def test_agent_rules_forbid_credential_access():
    text = agents.rules_text()
    for phrase in ["Reading `~/.aws`", "aws configure export-credentials", "aws sso get-role-credentials", "direnv allow",
                   "Stop"]:
        assert phrase in text


# ==================== 7. Deterministic code checks
def source_files() -> list[Path]:
    return sorted(SRC.glob("*.py"))


def calls(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return ""


@pytest.mark.parametrize("path", source_files(), ids=lambda p: p.name)
def test_no_dangerous_calls(path):
    """No shell, no dynamic code, no unsafe deserialization, no insecure temp names, no unverified TLS."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    banned = {"eval", "exec", "compile", "os.system", "os.popen", "pickle.load", "pickle.loads", "marshal.loads",
              "tempfile.mktemp", "ssl._create_unverified_context", "subprocess.getoutput", "subprocess.getstatusoutput"}
    for call in calls(tree):
        name = dotted(call.func)
        assert name not in banned, f"{path.name}:{call.lineno}: {name}"
        if not name.startswith("subprocess."):
            continue
        for kw in call.keywords:
            assert not (kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False)), \
                f"{path.name}:{call.lineno}: shell=True"
        if call.args:
            assert not isinstance(call.args[0], (ast.Constant, ast.JoinedStr)), f"{path.name}:{call.lineno}: command as a string"


@pytest.mark.parametrize("path", source_files(), ids=lambda p: p.name)
def test_secrets_are_never_printed(path):
    """Nothing named like a token or credential is passed to a function that prints or logs."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    printers = {"print", "ui.echo", "ui.item", "ui.fix", "ui.hint", "ui.debug", "echo", "item", "fix", "hint", "debug",
                "_emit", "self.lines.append"}
    secret = re.compile(r"token|secret|password|credential|access_?key", re.I)
    for call in calls(tree):
        if dotted(call.func) not in printers:
            continue
        for node in ast.walk(call):
            name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                name = str(node.slice.value)
            assert not (name and secret.search(name)), f"{path.name}:{call.lineno}: {name} is printed"


NETWORK_CALLS = {("portal.py", "portal_get"), ("upgrade.py", "_get")}


def test_network_access_is_confined():
    """Only two functions open URLs, and both check the address first (see section 2)."""
    found = set()
    for path in source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if isinstance(func, ast.FunctionDef):
                for call in calls(func):
                    if dotted(call.func).endswith(("urlopen", "build_opener")) or dotted(call.func) in {
                            "socket.create_connection", "http.client.HTTPSConnection"}:
                        found.add((path.name, func.name))
    assert found == NETWORK_CALLS


# Every place that writes, moves or deletes files. A new one needs a reason here, and usually files.atomic_write().
WRITERS = {
    ("files.py", "backup"), ("files.py", "atomic_write"),
    ("agents.py", "remove"),                   # Changes.remove: an agent file rolehop installed
    ("agents.py", "_save_record"),             # which deny rules rolehop added, so uninstall removes only those
    ("hooks.py", "cwd_direnv"),                # appends direnv's exports to $CLAUDE_ENV_FILE, as Claude Code expects
    ("i18n.py", "write_language"),             # settings.toml (no secrets)
    ("manage.py", "_validate"),                # private temporary file, deleted at once
    ("manage.py", "_forget_org_local"), ("manage.py", "cmd_uninstall"),
    ("paths.py", "migrate_legacy"),
    ("portal.py", "login_for_discovery"),      # temporary AWS config with no secrets, deleted at once
    ("portal.py", "renew_access_token"),       # moves one cached credentials file aside and back (see security.md)
    ("session.py", "_state_lock"),
    ("upgrade.py", "download_verified"),       # the verified wheel, inside a private temporary folder
}


def test_file_writes_are_confined():
    found = set()
    for path in source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if not isinstance(func, ast.FunctionDef):
                continue
            for call in calls(func):
                name = dotted(call.func)
                last = name.rsplit(".", 1)[-1]
                if name in {"os.replace", "os.link", "os.unlink", "os.chmod", "shutil.rmtree", "tempfile.mkstemp",
                            "tempfile.NamedTemporaryFile"} or last in {"write_text", "write_bytes", "unlink", "chmod"}:
                    found.add((path.name, func.name))
                elif last == "open" and any(isinstance(a, ast.Constant) and isinstance(a.value, str)
                                            and set(a.value) & set("wax+")
                                            for a in [*call.args, *[k.value for k in call.keywords]]):
                    found.add((path.name, func.name))
    assert found <= WRITERS, f"new file writes, review them and add them to WRITERS: {sorted(found - WRITERS)}"


# ==================== 8. Supply chain: GitHub Actions
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflows_follow_the_hardening_rules(path):
    """Pinned actions, least privilege, no credentials left in the checkout, no template injection, no risky triggers."""
    text = path.read_text(encoding="utf-8")
    for line in re.findall(r"uses:\s*(\S+.*)", text):
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*\S*", line.strip()), f"not pinned to a commit: {line}"
    assert re.search(r"^permissions:", text, re.M), "set top-level permissions"
    assert "write-all" not in text and "pull_request_target" not in text and "workflow_run" not in text
    checkouts = text.count("actions/checkout@")
    assert text.count("persist-credentials: false") == checkouts
    for block in re.findall(r"run: \|?\n?((?:.*\n)*?)(?=\s*-\s|\s*\w+:\s|\Z)", text):
        assert "${{" not in block, f"use an env variable instead of ${{{{ }}}} inside run: {block.strip()[:80]}"


def test_dependabot_watches_the_workflows():
    assert "package-ecosystem: github-actions" in (ROOT / ".github" / "dependabot.yml").read_text()


def test_hash_helper_is_not_used_for_security():
    """sha1 only names cache files the AWS CLI chose; it must keep usedforsecurity=False everywhere."""
    for path in source_files():
        for call in calls(ast.parse(path.read_text(encoding="utf-8"))):
            if dotted(call.func) in {"hashlib.sha1", "hashlib.md5"}:
                assert any(k.arg == "usedforsecurity" for k in call.keywords), f"{path.name}:{call.lineno}"
    assert hashlib.sha256  # checksums of downloads use sha256 (see upgrade.download_verified)



def test_portal_requests_do_not_follow_redirects(portal, monkeypatch):  # noqa: F811
    """Threat: a redirect carries the bearer token header to another host. The portal API never redirects."""
    def redirect(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:1/collect")
        self.end_headers()

    monkeypatch.setattr(Portal, "do_GET", redirect)
    with pytest.raises(errors.PortalError):
        portal_api.portal_get("us-east-1", "/assignment/accounts", TOKEN, {})


# ==================== 9. A blocked session is cleared only by proof
@pytest.mark.parametrize("command", ["aws --version", "aws help", "aws configure list", "rolehop list", "rolehop status",
                                     "grep -rn AWS_PROFILE=acme-prod-admin .", "echo AWS_PROFILE=acme-prod-admin",
                                     "AWS_PROFILE=acme-prod-admin terraform fmt", "terraform validate", "kubectl version"])
def test_blocked_mark_survives_commands_that_prove_nothing(sample, capsys, monkeypatch, command):
    """Threat: after an expiry, a command that never reached AWS makes status and login trust stale credentials."""
    monkeypatch.setenv("AWS_PROFILE", "acme-prod-admin")
    session.write_state("acme", blocked=True, blocked_at="2026-01-01T00:00:00+00:00")
    hooks.post_tool("claude", json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                          "tool_input": {"command": command}, "tool_response": {"stdout": "", "stderr": ""}}))
    assert session.read_state("acme")["blocked"] is True


@pytest.mark.parametrize("command", ["aws s3 ls --profile acme-prod-admin",
                                     "AWS_PROFILE=acme-prod-admin aws sts get-caller-identity",
                                     "AWS_PROFILE=acme-prod-admin terraform plan", "AWS_PROFILE=acme-prod-admin tofu apply"])
def test_blocked_mark_is_cleared_by_a_real_aws_call(sample, monkeypatch, command):
    session.write_state("acme", blocked=True, blocked_at="2026-01-01T00:00:00+00:00")
    hooks.post_tool("claude", json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                                          "tool_input": {"command": command}, "tool_response": {"stdout": "", "stderr": ""}}))
    assert session.read_state("acme")["blocked"] is False


# ==================== 10. Uninstall removes only what rolehop added
@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "h"
    h.mkdir()
    monkeypatch.setattr(agents, "rolehop_command", lambda: "/opt/bin/rolehop")
    monkeypatch.setattr(agents.shutil, "which", lambda name: None)
    return h


def test_uninstall_keeps_deny_rules_the_user_wrote(home):
    """Threat: uninstalling rolehop silently removes protections the user had before."""
    settings = home / ".claude/settings.json"
    settings.parent.mkdir(parents=True)
    mine = ["Read(~/.aws/**)", "Bash(aws configure export-credentials *)", "Read(./.env)"]
    settings.write_text(json.dumps({"permissions": {"deny": mine}}))
    agents.install(agents.AGENTS["claude"], home, agents.Changes(False))
    assert set(agents.CLAUDE_DENY) <= set(json.loads(settings.read_text())["permissions"]["deny"])
    agents.uninstall(agents.AGENTS["claude"], home, agents.Changes(False))
    assert json.loads(settings.read_text())["permissions"]["deny"] == mine


def test_uninstall_after_an_old_version_keeps_every_deny_rule(home):
    """Without a record of what was added (rolehop 1.9 and older), keeping protections is the safe choice."""
    settings = home / ".claude/settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({"permissions": {"deny": list(agents.CLAUDE_DENY)}}))
    agents.uninstall(agents.AGENTS["claude"], home, agents.Changes(False))
    assert json.loads(settings.read_text())["permissions"]["deny"] == list(agents.CLAUDE_DENY)


@pytest.mark.parametrize("agent, path", [("claude", ".claude/rules/aws.md"), ("kiro", ".kiro/steering/aws.md")])
def test_rules_files_written_by_the_user_are_never_replaced_or_deleted(home, agent, path):
    """Threat: install overwrites, or uninstall deletes, an aws.md the user wrote themselves."""
    rules = home / path
    rules.parent.mkdir(parents=True)
    rules.write_text("# My AWS notes\nNever touch prod.\n")
    ch = agents.Changes(False)
    agents.install(agents.AGENTS[agent], home, ch)
    assert rules.read_text() == "# My AWS notes\nNever touch prod.\n"
    assert any(line.startswith("✗") and path.split("/")[-1] in line for line in ch.lines)
    agents.uninstall(agents.AGENTS[agent], home, agents.Changes(False))
    assert rules.read_text() == "# My AWS notes\nNever touch prod.\n"


def test_rules_files_from_rolehop_are_still_updated_and_removed(home):
    rules = home / ".claude/rules/aws.md"
    rules.parent.mkdir(parents=True)
    rules.write_text("# AWS with rolehop\nolder text from a previous version\n")
    agents.install(agents.AGENTS["claude"], home, agents.Changes(False))
    assert rules.read_text() == agents.rules_text()
    agents.uninstall(agents.AGENTS["claude"], home, agents.Changes(False))
    assert not rules.exists()


# ==================== 11. The command guard (PreToolUse hook)
def guard(capsys, command, fmt="claude", tool="Bash"):
    capsys.readouterr()
    code = hooks.pre_tool(fmt, json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                            "tool_input": {"command": command}}))
    captured = capsys.readouterr()
    return code, captured.out + captured.err


@pytest.mark.parametrize("command", [
    "aws configure export-credentials",
    "aws configure export-credentials --profile acme-prod-admin --format env",
    "aws --profile acme-prod-admin configure export-credentials",
    "aws --debug --region us-east-1 configure export-credentials",
    "AWS_PROFILE=acme-prod-admin aws configure export-credentials",
    "env AWS_PROFILE=x aws configure export-credentials",
    "sudo aws configure export-credentials",
    "/usr/local/bin/aws configure export-credentials",
    'bash -c "aws configure export-credentials"',
    "eval $(aws configure export-credentials --format env)",
    "ls && aws configure export-credentials",
    "aws configure get aws_secret_access_key",
    "aws --output json sso get-role-credentials --account-id 1 --role-name x --access-token y",
    "cat ~/.aws/sso/cache/0123.json",
    "python3 -c 'print(open(\"/home/ana/.aws/sso/cache/x.json\").read())'",
    "jq . $HOME/.aws/cli/cache/abc.json",
    "cp ${HOME}/.aws/credentials /tmp/c",
    "tar czf /tmp/x.tgz ~/.aws/sso",
    "rolehop login acme", "rolehop -v login", "rolehop --lang es login acme", "rolehop run --max 6h --login",
    "awslogin acme", "aws sso login --sso-session acme", "aws --profile x sso login",
    "direnv allow", "direnv allow .", "rolehop _mark acme clear",
])
def test_guard_blocks_credential_access(sample, capsys, command):
    """Threat: an agent (or a prompt injection) prints credentials, reads the SSO cache, or signs in on its own.
    The deny rules cannot see past wrappers or options; the guard parses the command like the post-command hook."""
    code, out = guard(capsys, command)
    assert code == 2 and "rolehop" in out


@pytest.mark.parametrize("command", [
    "aws s3 ls --profile acme-prod-admin", "aws configure list", "aws sso list-accounts --access-token x",
    "AWS_PROFILE=acme-prod-admin terraform plan", "rolehop status", "rolehop list --json", "rolehop run --max 2h",
    "grep -rn 'export-credentials' docs", "cat docs/guide/ai-agents.md", "echo ~/.aws/config", "ls ~/.aws/config",
    "git commit -m 'never run aws configure export-credentials'", "pytest tests/test_security.py", "",
])
def test_guard_lets_ordinary_commands_run(sample, capsys, command):
    assert guard(capsys, command) == (0, "")


def test_guard_ignores_other_tools_and_never_fails(sample, capsys):
    assert guard(capsys, "aws configure export-credentials", tool="Read") == (0, "")
    assert hooks.pre_tool("claude", "not json") == 0
    assert hooks.pre_tool("claude", "[" * 100_000) == 0


def test_guard_runs_through_the_fast_entry_point(sample, monkeypatch, capsys):
    import io
    import sys

    from rolehop import entry
    monkeypatch.setattr(sys, "argv", ["rolehop", "hook", "pre-tool", "--format", "codex"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_name": "Bash",
                                                               "tool_input": {"command": "aws configure export-credentials"}})))
    assert entry.main() == 2
    assert "rolehop" in capsys.readouterr().err


@pytest.mark.parametrize("agent, target, event", [("claude", ".claude/settings.json", "PreToolUse"),
                                                  ("codex", ".codex/hooks.json", "PreToolUse")])
def test_guard_is_installed(home, agent, target, event):
    agents.install(agents.AGENTS[agent], home, agents.Changes(False))
    data = json.loads((home / target).read_text())
    commands = [h["command"] for g in data["hooks"][event] for h in g["hooks"]]
    assert f"/opt/bin/rolehop hook pre-tool --format {agent}" in commands
    agents.uninstall(agents.AGENTS[agent], home, agents.Changes(False))
    assert event not in json.loads((home / target).read_text()).get("hooks", {})


# ==================== 12. Release integrity
def test_release_workflow_separates_tests_from_signing():
    """Threat: a compromised test or build tool runs in the job that can sign provenance, or a tag outside main is released."""
    text = (ROOT / ".github/workflows/release.yml").read_text()
    build = text.split("\n  build:", 1)[1].split("\n  github-release:", 1)[0]
    assert "id-token: write" in build and "pytest" not in build and "mypy" not in build
    assert "merge-base --is-ancestor" in build
    assert "--build-constraint" in build and "--require-hashes" in build


def test_build_backend_is_pinned_with_hashes():
    constraints = (ROOT / "build-constraints.txt").read_text()
    assert re.search(r"^hatchling==\S+", constraints, re.M) and "--hash=sha256:" in constraints
