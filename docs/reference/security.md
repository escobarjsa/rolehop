# Security

`rolehop` sits next to the most sensitive things on a developer machine: AWS SSO sessions, the config that every AWS tool reads, and the settings of AI agents that run commands on their own. This page explains what it protects, how, and which tests prove it.

## Security model

- **No secrets at rest.** `rolehop` never stores or writes tokens or keys. Login and credential refresh are handled by the AWS CLI and SDKs.
- **Token in memory only.** `init`, `discover` and `refresh` read the cached SSO token in memory to query the AWS access portal (`portal.sso.<region>.amazonaws.com`). It is never printed, logged, written or sent anywhere else, and portal requests never follow a redirect.
- **Token renewal without touching it.** When the access-portal token has expired, rolehop moves one role's cached credentials in `~/.aws/cli/cache` aside so the AWS CLI renews the token itself on the next call, and puts them back if renewal fails. This is the only file rolehop touches in the AWS CLI caches.
- **No injection.** Every value from `orgs.toml` is validated against strict patterns (names, HTTPS URLs, regions, 12-digit IDs, IAM role ARNs) before anything reaches `~/.aws/config`. Whitespace, control characters, brackets and comment characters are rejected. Data from the access portal is checked too: account IDs must be 12 digits, and names are cleaned before they are shown.
- **Clean terminal output.** Everything rolehop prints goes through one filter that removes control characters, so a name from the portal or an error from AWS cannot move the cursor, rename the terminal window or hide text.
- **Safe writes.** Validated output is parsed as INI, written atomically with mode `0600`, with a timestamped backup, and only inside `rolehop`'s own blocks. `orgs.toml`, shell rc files and agent settings are also written atomically and keep their permissions and symlinks, so an interrupted write never leaves them half-written. Backups are always private (`0600`). The one exception is a file mounted on its own, as dev containers do: it cannot be replaced, so it is written in place.
- **Only its own changes.** Uninstalling removes only what rolehop added: the deny rules it recorded as added (rules you had before stay), and rules files it wrote. A rules file you wrote yourself is never replaced or deleted.

## Guardrails for AI agents

Agents get three layers. None of them is a sandbox; together they make an accident or a prompt injection much harder.

1. **Rules** tell the agent to use profiles, never read `~/.aws`, never print credentials, and stop when the session expires.
2. **Claude Code deny rules** in `~/.claude/settings.json` block the obvious forms: `aws configure export-credentials`, `aws configure get`, `aws sso get-role-credentials`, interactive logins, `direnv allow`, reading or editing `~/.aws`, also with options before the subcommand (`aws --profile x configure export-credentials`). Claude Code documents that these rules match the start of a command and are not a security boundary.
3. **The command guard** (`rolehop hook pre-tool`, Claude Code and Codex) runs before every shell command and parses it the way the expiry hook does: through `sudo`, `env`, `bash -c`, `timeout`, `xargs`, `eval`, full paths, `&&`, `;`, pipes, subshells and options. It refuses, with a reason the agent sees:
    - commands that print credentials: `aws … configure export-credentials`, `aws … configure get`, `aws … sso get-role-credentials`;
    - any command that touches `~/.aws/sso`, `~/.aws/cli/cache` or `~/.aws/credentials` (`cat`, `cp`, `tar`, a Python one-liner…);
    - sign-ins, which need you in the browser: `rolehop login`, `rolehop run --login`, `awslogin`, `aws sso login`;
    - `direnv allow` and the internal `rolehop _mark`.

    `~/.aws/config` stays readable: it holds no secrets. If the guard itself fails, the command runs (Claude Code and Codex treat a crashed hook as "no decision"), so a bug can never lock you out of your agent. On Codex, approve the new hooks with `/hooks`.

For a hard boundary, also turn on your agent's sandbox. Claude Code's sandbox hides `~/.aws` from sandboxed commands; set `"sandbox": {"allowUnsandboxedCommands": false}` so commands cannot retry outside it.

## Test-only overrides

`ROLEHOP_PORTAL_ENDPOINT` and `ROLEHOP_RELEASES_URL` exist for the test suite. They are accepted only when they point to this computer (`127.0.0.1`, `localhost`, `::1`). Anything else is refused before a request is made: otherwise an environment variable, for example from a repository's `.envrc`, could send your SSO token to another server, or choose what `rolehop upgrade` installs.

## Supply chain

- **Pinned CI.** Every GitHub Action in the workflows is pinned to a full commit SHA, and Dependabot proposes updates. Workflows have least-privilege permissions, never keep git credentials, and never expand `${{ }}` inside scripts.
- **Separated signing.** In the release workflow, lint and tests run in a job without signing permissions. The job that can sign only checks that the tagged commit is on `main` and builds with the pinned backend.
- **Pinned build backend.** `uv build` uses `build-constraints.txt`: exact versions of hatchling and its dependencies, with hashes.
- **Provenance.** Releases are built by GitHub Actions from the tagged commit, which must match the package version. Each wheel and sdist gets a signed build provenance attestation (Sigstore) and is listed in `SHA256SUMS`.
- **Verified upgrades.** `rolehop upgrade` accepts only `rolehop-<version>-py3-none-any.whl` files downloaded from `https://github.com/escobarjsa/rolehop/releases/download/`, checks their SHA-256 against both the GitHub asset digest and `SHA256SUMS`, and installs only the verified file. The checksums protect the download; they come from the same release, so the attestation (`gh attestation verify`) is what proves who built it.
- **Protected main branch.** Changes land through pull requests that must pass CI; force pushes and deletion are blocked.
- **No runtime dependencies.** Nothing outside the Python standard library is installed with rolehop.

## How it is tested

`tests/test_security.py` turns each point above into deterministic checks that run in CI on every pull request. When one fails, the code has to change, not the test.

| Threat | What the tests check |
|---|---|
| The SSO token leaks | It never appears in the output (including `--verbose`), in errors, or in any file, for `discover`, `refresh` and `doctor`. No variable named like a token or credential is passed to a function that prints. |
| An override sends secrets or code elsewhere | Remote, `file://`, look-alike (`127.0.0.1.attacker.example`, `localhost@attacker`) and malformed addresses are refused for the portal and the release feed. Portal redirects are refused. |
| A tampered release is installed | Wheels with another name, a path (`../`, `/home/…`), another host or plain `http` are refused. |
| Injection into `~/.aws/config` | Twelve payloads (newlines, `\r`, `]`, `#`, `;`, NUL, ESC, DEL, Unicode line separators…) in every `orgs.toml` field are either rejected or leave no trace in the output. |
| Hostile portal data | Escape sequences in account names never reach the terminal, and a malformed account ID never reaches the TOML that `discover` prints. |
| Terminal escape injection | No control or bidirectional characters survive any `ui` output function. |
| Broken or hijacked hook command | Install paths with spaces and shell characters are quoted. |
| World-readable files | `~/.aws/config`, `orgs.toml` and their backups are `0600`. |
| A hook hangs or crashes the agent | Deeply nested JSON, binary data, 5 MB of output and pathological commands return in under 5 seconds with exit code 0. |
| The agent reads or prints credentials | The guard blocks 28 forms (wrappers, full paths, options, `eval $(…)`, chains, cache paths) and lets 14 ordinary commands through. It is installed for Claude Code and Codex and removed on uninstall. |
| A stale "session expired" mark is cleared | `aws --version`, `aws configure list`, `terraform fmt`, `rolehop list` or a grep never clear it; real AWS calls do. |
| Uninstall removes too much | Your own deny rules and your own `aws.md` survive install and uninstall. |
| Dangerous code is introduced | No `eval`, `exec`, `os.system`, `shell=True`, string commands, `pickle`, `tempfile.mktemp` or unverified TLS anywhere in the package. |
| Network or file access spreads | Only two functions open URLs, and only an explicit list of functions writes, moves or deletes files. A new one fails the test until it is reviewed. |
| Workflow weaknesses | Every action is pinned to a commit, permissions are set, checkouts drop credentials, no `${{ }}` inside scripts, no `pull_request_target`; signing is separated from tests and the build backend is pinned with hashes. |

The whole test suite also refuses network access: any test that tries to resolve a name or connect outside `127.0.0.1` fails.

CI also runs `ruff` with its security rules (`S`), and the workflows were audited with [zizmor](https://docs.zizmor.sh/).

## What `rolehop` does not do

- It does not raise or change IAM Identity Center session durations.
- It does not limit which roles an agent may use - choose the permission sets you grant your user accordingly, and use each agent's sandbox and permission features.
- It cannot keep an agent working with AWS after the portal session ends. That is a property of SSO, by design. Use pipelines with their own roles (OIDC) for unattended infrastructure changes.
- It cannot stop a program from reading files on its own: the guard sees command lines, not what a script does once it runs. That is what a sandbox is for.

## Reporting a vulnerability

Please use **GitHub → Security → Report a vulnerability** on the [repository](https://github.com/escobarjsa/rolehop/security) to report privately. Do not open a public issue for security problems.
