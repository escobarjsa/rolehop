# Security

`rolehop` sits next to the most sensitive things on a developer machine: AWS SSO sessions, the config that every AWS tool reads, and the settings of AI agents that run commands on their own. This page explains what it protects, how, and which tests prove it.

## Security model

- **No secrets at rest.** `rolehop` never stores or writes tokens or keys. Login and credential refresh are handled by the AWS CLI and SDKs.
- **Token in memory only.** `init`, `discover` and `refresh` read the cached SSO token in memory to query the AWS access portal (`portal.sso.<region>.amazonaws.com`). It is never printed, logged, written or sent anywhere else, and portal requests never follow a redirect.
- **Token renewal without touching it.** When the access-portal token has expired, rolehop moves one role's cached credentials in `~/.aws/cli/cache` aside so the AWS CLI renews the token itself on the next call, and puts them back if renewal fails. This is the only file rolehop touches in the AWS CLI caches.
- **No injection.** Every value from `orgs.toml` is validated against strict patterns (names, HTTPS URLs, regions, 12-digit IDs, IAM role ARNs) before anything reaches `~/.aws/config`. Whitespace, control characters, brackets and comment characters are rejected. Data from the access portal is checked too: account IDs must be 12 digits, and names are cleaned before they are shown.
- **Clean terminal output.** Everything rolehop prints goes through one filter that removes control characters, so a name from the portal or an error from AWS cannot move the cursor, rename the terminal window or hide text.
- **Safe writes.** Validated output is parsed as INI, written atomically with mode `0600`, with a timestamped backup, and only inside `rolehop`'s own blocks. `orgs.toml`, shell rc files and agent settings are also written atomically and keep their permissions and symlinks, so an interrupted write never leaves them half-written. Backups are always private (`0600`). The one exception is a file mounted on its own, as dev containers do: it cannot be replaced, so it is written in place.
- **Only its own changes.** Uninstalling removes only what rolehop added: the deny rules it recorded as added (rules you had before stay), and rules files it wrote, which carry a marker line. A rules file you wrote yourself is never replaced or deleted, even if it mentions rolehop, and a rules file rolehop wrote is backed up before it is removed, in case you edited it.

## Guardrails for AI agents

Agents get three layers. None of them is a sandbox; together they make an accident or a prompt injection much harder.

1. **Rules** tell the agent to use profiles, never read `~/.aws`, never print credentials, and stop when the session expires.
2. **Claude Code deny rules** in `~/.claude/settings.json` block the obvious forms: `aws configure export-credentials`, `aws configure get`, `aws sso get-role-credentials`, `aws --debug`, interactive logins, `direnv allow`, reading or editing `~/.aws`, also with options before the subcommand (`aws --profile x configure export-credentials`). Claude Code documents that these rules match the start of a command and are not a security boundary.
3. **The command guard** (`rolehop hook pre-tool`, for Claude Code's Bash and Monitor tools and for Codex) runs before every shell command. It reads the command like a shell would: quotes and escapes are resolved (`a\ws`, `exp""ort`, `aws sso lo''gin`), redirections are set aside (`>file`), and it looks through `sudo`, `env`, `stdbuf`, `setsid`, `timeout`, `xargs`, `eval`, `find -exec`, `bash -c`, `sh -c`, `fish -c`, `script -c`, here-strings and here-documents fed to a shell, `python -m awscli`, `.exe` names on WSL, full paths, `&&`, `;`, pipes and subshells. It follows `cd` and the working directory the agent reports. It refuses, with a reason the agent sees:
    - commands that print credentials: `aws … configure export-credentials`, `aws … configure get` for a secret key, `aws … sso get-role-credentials`, and any `aws … --debug`, which logs request headers with the SSO token;
    - any command that reaches into `~/.aws` beyond `config`: `~/.aws/sso`, `~/.aws/cli/cache`, `~/.aws/credentials`, the whole folder (`tar`, `cp -r`, `grep -r`), globs such as `~/.a*/sso`, also from inside `~/.aws` (`cd ~/.aws && cat sso/cache/…`) and inside a Python one-liner. Listing names (`ls`, `stat`) is allowed;
    - commands that point AWS tools or rolehop at another server, proxy or certificate (`AWS_ENDPOINT_URL*`, `HTTPS_PROXY`, `AWS_CA_BUNDLE`, `SSL_CERT_FILE`…), which could send the SSO token elsewhere;
    - sign-ins, which need you in the browser: `rolehop login`, `rolehop run --login`, `rolehop refresh --login`, `awslogin`, `aws sso login`, `aws configure sso`;
    - `direnv allow` and the internal `rolehop _mark`.

    Text inside quotes or written to a file (`git commit -m "…aws sso login…"`, a here-document) is not treated as a command. `~/.aws/config` stays readable: it holds no secrets. Commands longer than 100,000 characters are only searched as text, so parsing can never make the hook time out. If the guard itself fails, the command runs (Claude Code and Codex treat a crashed hook as "no decision"), so a bug can never lock you out of your agent. On Codex, approve the new hooks with `/hooks`.

    Known limits: the guard reads command lines, not what a script does once it runs, and a search for a literal path such as `grep '.aws/sso' src` is refused even though it reads nothing. Run that kind of command yourself.

For a hard boundary, also turn on your agent's sandbox. Claude Code's sandbox hides `~/.aws` from sandboxed commands; set `"sandbox": {"allowUnsandboxedCommands": false}` so commands cannot retry outside it.

## Test-only overrides

`ROLEHOP_PORTAL_ENDPOINT` and `ROLEHOP_RELEASES_URL` exist for the test suite. They are accepted only when they point to this computer (`127.0.0.1`, `localhost`, `::1`). Anything else is refused before a request is made: otherwise an environment variable, for example from a repository's `.envrc`, could send your SSO token to another server, or choose what `rolehop upgrade` installs.

The `aws` processes rolehop starts (session checks, sign-in, token renewal) run without `AWS_ENDPOINT_URL*`, so those variables cannot redirect the token either. Proxies and custom certificate bundles (`HTTPS_PROXY`, `SSL_CERT_FILE`) are still honored, because corporate networks need them: the command guard refuses them when an agent sets them for an AWS command.

## Supply chain

- **Pinned CI.** Every GitHub Action in the workflows is pinned to a full commit SHA, and Dependabot proposes updates. Workflows pin the uv version, install from the lockfile (`uv run --locked`), have least-privilege permissions, never keep git credentials, and never expand `${{ }}` inside scripts. The release jobs do not use the build cache.
- **Separated signing.** In the release workflow, lint and tests run in a job without signing permissions. The job that can sign only checks that the tagged commit is on `main` and builds with the pinned backend.
- **Pinned build backend.** `uv build` uses `build-constraints.txt`: exact versions of hatchling and its dependencies, with hashes.
- **Provenance.** Releases are built by GitHub Actions from the tagged commit, which must match the package version. Each wheel and sdist gets a signed build provenance attestation (Sigstore) and is listed in `SHA256SUMS`.
- **Verified upgrades.** `rolehop upgrade` accepts only `vX.Y.Z` releases with a `rolehop-<version>-py3-none-any.whl` file downloaded from `https://github.com/escobarjsa/rolehop/releases/download/`, checks its SHA-256 against both the GitHub asset digest and `SHA256SUMS`, and installs only the verified file. A release without a wheel is refused: nothing is ever installed unverified. The checksums protect the download; they come from the same release, so the attestation (`gh attestation verify`) is what proves who built it.
- **Protected main branch.** Changes land through pull requests that must pass CI; force pushes and deletion are blocked.
- **No runtime dependencies.** Nothing outside the Python standard library is installed with rolehop.

## How it is tested

`tests/test_security.py` turns each point above into deterministic checks that run in CI on every pull request. When one fails, the code has to change, not the test.

| Threat | What the tests check |
|---|---|
| The SSO token leaks | It never appears in the output (including `--verbose`), in errors, or in any file, for `discover`, `refresh` and `doctor`. No variable named like a token or credential is passed to a function that prints. |
| An override sends secrets or code elsewhere | Remote, `file://`, look-alike (`127.0.0.1.attacker.example`, `localhost@attacker`) and malformed addresses are refused for the portal and the release feed. Portal redirects are refused. |
| A tampered release is installed | Wheels with another name, a path (`../`, `/home/…`), another host or plain `http`, odd tags and releases without a wheel are refused. `aws` processes started by rolehop get no endpoint overrides. |
| Injection into `~/.aws/config` | Twelve payloads (newlines, `\r`, `]`, `#`, `;`, NUL, ESC, DEL, Unicode line separators…) in every `orgs.toml` field are either rejected or leave no trace in the output. |
| Hostile portal data | Escape sequences in account names never reach the terminal, and a malformed account ID never reaches the TOML that `discover` prints. |
| Terminal escape injection | No control or bidirectional characters survive any `ui` output function. |
| Broken or hijacked hook command | Install paths with spaces and shell characters are quoted. |
| World-readable files | `~/.aws/config`, `orgs.toml` and their backups are `0600`, and backups are created private, not made private afterwards. Invalid values are never written to `orgs.toml`. |
| A hook hangs or crashes the agent | Deeply nested JSON, binary data, 5 MB of output and pathological commands return in under 5 seconds with exit code 0. |
| The agent reads or prints credentials | The guard blocks 89 forms (wrappers, shells, full paths, `.exe`, quote and escape tricks, redirections, options, `--debug`, `eval $(…)`, `xargs`, here-strings, cache paths, globs, `cd ~/.aws`, endpoint and proxy variables) and lets 29 ordinary commands through, including quoted text and here-documents that only mention them. It covers Claude Code's Monitor tool and the working directory the agent reports, and its parsing time stays linear on huge commands. |
| A stale "session expired" mark is cleared | `aws --version`, `aws configure list`, `terraform fmt`, `rolehop list` or a grep never clear it; real AWS calls do. |
| Uninstall removes too much | Your own deny rules and your own `aws.md` (even one that mentions rolehop) survive install and uninstall; an edited rules file is backed up before removal. Credentials left by an interrupted renewal are cleaned up. |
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
