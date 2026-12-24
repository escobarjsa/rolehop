# AI coding agents

`rolehop` teaches AI coding agents how to work with your AWS profiles:

- **Choose freely.** Pick whatever profile and role the task needs - Admin included - read the catalog with `rolehop list`, and say which profile was used.
- **Never touch credentials.** Do not read `~/.aws`, export keys, or paste portal access keys.
- **Stop on expiry.** When the SSO session ends, stop retrying, do not switch to another profile to work around it, and ask the user to run `rolehop login <org>`.
- **Unattended work.** Before the user leaves, ask them to run `rolehop run --login --max <duration>`. Infrastructure changes go through PRs and pipelines.

## Commands

```bash
rolehop agent list                    # detected agents and what is installed
rolehop agent install                 # install into detected agents
rolehop agent install claude codex    # install into specific agents
rolehop agent install --dry-run       # preview
rolehop agent uninstall --all         # remove everything
rolehop agent rules                   # print the rules (e.g. to paste into Cursor)
```

## Support matrix

| Agent | Global instructions | Session-expired hook |
|---|---|---|
| Claude Code | `~/.claude/rules/aws.md` | :lucide-check: `PostToolUse` / `PostToolUseFailure` + command guard (`PreToolUse`, shell and file edits) + `deny` rules + `CwdChanged` (direnv) |
| OpenAI Codex CLI | block in `~/.codex/AGENTS.md` | :lucide-check: `~/.codex/hooks.json` - approve it with `/hooks` |
| Kiro (CLI and IDE) | `~/.kiro/steering/aws.md` | - |
| GitHub Copilot CLI | block in `~/.copilot/copilot-instructions.md` | :lucide-check: `~/.copilot/hooks/rolehop.json` |
| Gemini CLI | block in `~/.gemini/GEMINI.md` | :lucide-check: `AfterTool` |
| Qwen Code | block in `~/.qwen/QWEN.md` | :lucide-check: `PostToolUse` |
| OpenCode · Amp · Pi · Devin Desktop (Windsurf) | block in their `AGENTS.md` / `global_rules.md` | - |
| Cursor | no global file: paste `rolehop agent rules` in **Settings → Rules** | uses the Claude Code hooks |

Everything is idempotent and backed up. In shared files such as `AGENTS.md`, `rolehop` only adds or replaces its own marked block and leaves the rest untouched.

## How the hook works

After every shell command the agent runs, the hook (`rolehop hook post-tool --format <agent>`) inspects the result:

```mermaid
flowchart LR
    A[Agent runs aws / terraform / …] --> B{Output contains an<br/>SSO expiry error?}
    B -- no --> C[Command succeeded:<br/>clear the blocked mark]
    B -- yes --> D[Mark org as blocked]
    D --> E[Inject: stop and ask for<br/>rolehop login &lt;org&gt;]
    D --> F[Flag the terminal pane<br/>Herdr, if present]
```

- It only reacts to commands that run an AWS program (`aws`, `terraform`, `tofu`, `terragrunt`, `cdk`, `sam`, `eksctl`, `kubectl`) or set `AWS_PROFILE=`. It sees through wrappers and runners such as `sudo`, `env`, `timeout`, `xargs`, `bash -c`, `uv run` or `npx`, and checks every line of a multi-line command. Commands that only mention AWS, like `grep aws notes.txt`, are ignored.
- Programs that may or may not call AWS (`python`, `node`, `make`, `helm`, `pulumi`, `ansible`, shell scripts…) count only when they print one of the specific SSO expiry messages to `stderr` or as an error. Their success does not clear the blocked mark, because it proves nothing about the session.
- On success it looks at `stderr` only, so CloudTrail logs or files that happen to contain `ExpiredToken` do not raise false alarms.
- After a successful AWS command, if an estimated 30 minutes or less are left in the session, it tells the agent once per login: do what needs AWS first, and let the user know they can renew with `rolehop login <org> --force`. This needs a login made with rolehop 1.9.0 or later.
- It runs after every shell command, so it loads only what it needs and does not start the full CLI.
- A hook never breaks the agent session: any internal error exits silently.

## Claude Code permission rules

For Claude Code, `rolehop` also merges these `deny` rules into `~/.claude/settings.json`. They block credential leaks, not roles:

```text
Read(~/.aws/**)          Edit(~/.aws/**)
Bash(aws configure export-credentials *)    Bash(aws * configure export-credentials *)
Bash(aws configure get *secret*)   Bash(aws configure get *token*)   Bash(aws configure get *access_key*)
Bash(aws sso get-role-credentials *)        Bash(aws * sso get-role-credentials *)
Bash(aws --deb*)   Bash(aws * --deb*)   Bash(aws --d *)   Bash(aws --de *)
Bash(aws configure set *)   Bash(aws configure import *)   Bash(aws iam create-access-key *)
Bash(aws sts assume-role *)   Bash(aws sts get-session-token *)   Bash(aws sts get-federation-token *)
Bash(aws sso login *)    Bash(aws * sso login *)    Bash(aws login *)    Bash(aws configure sso *)    Bash(awslogin *)
Bash(rolehop login *)    Bash(rolehop * login *)    Bash(rolehop run --login *)    Bash(rolehop run * --login *)
Bash(rolehop _mark *)    Bash(rolehop hook *)    Bash(rolehop agent uninstall *)    Bash(rolehop uninstall *)
Bash(direnv allow *)     Bash(direnv permit *)    Bash(direnv grant *)    Bash(direnv edit *)
Bash(assume *)           Bash(granted *)          Bash(aws history show*)
Edit(~/.claude/settings.json)   Edit(~/.claude/settings.local.json)
Edit(~/.claude/.rolehop-deny.json)   Edit(~/.codex/hooks.json)
Edit(~/.local/bin/rolehop)   Edit(~/.local/bin/awslogin)
```

It records which rules it added: uninstalling removes only those that rolehop ships, and rules you already had stay.

## The command guard

Deny rules match the start of a command, so `sudo aws configure export-credentials` or `bash -c "…"` get past them. For Claude Code (its Bash and Monitor tools, and its file tools Edit, Write, MultiEdit and NotebookEdit) and Codex (shell commands and `apply_patch`), rolehop also installs a `PreToolUse` hook, `rolehop hook pre-tool`, that reads each shell command before it runs, the way a shell would: quotes, escapes, redirections, wrappers, shells, full paths, chains and options. It refuses commands that print or create credentials (including `aws --debug`), anything that reaches into `~/.aws` beyond reading `config`, changes to `~/.aws/config`, endpoint and certificate overrides, sign-ins, `.envrc` approval and changes to its own hooks, and tells the agent why. When part of a command is built at run time, it checks the text instead:

```text
rolehop blocked this command: it prints AWS credentials. Use AWS through profiles instead
(AWS_PROFILE=<profile> aws ...). If the user needs this, ask them to run it in their own terminal.
```

Ordinary AWS work (`AWS_PROFILE=… aws s3 ls`, `terraform plan`, reading `~/.aws/config`) is never blocked. If the guard itself fails, a command that mentions AWS or a protected file is refused and any other command runs. See [Security](../reference/security.md#guardrails-for-ai-agents).

!!! warning "Rules are guidance, not a sandbox"

    Instructions guide well-behaved agents. Protect your machine with each agent's own mechanisms as well - sandboxing and permission rules. rolehop does not turn on a sandbox for you: not every agent has one, and Claude Code's hides `~/.aws`, which stops the agent's own `aws` commands.
