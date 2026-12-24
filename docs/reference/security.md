# Security

`rolehop` sits next to the most sensitive things on a developer machine: AWS SSO sessions, the config that every AWS tool reads, and the settings of AI agents that run commands on their own. This page explains what it protects, how, and which tests prove it.

## Security model

- **No secrets at rest.** `rolehop` never stores or writes tokens or keys. Login and credential refresh are handled by the AWS CLI and SDKs.
- **Token in memory only.** `init`, `discover` and `refresh` read the cached SSO token in memory to query the AWS access portal (`portal.sso.<region>.amazonaws.com`). It is never printed, logged, written or sent anywhere else, and portal requests never follow a redirect.
- **Token renewal without touching it.** When the access-portal token has expired, rolehop moves one role's cached credentials in `~/.aws/cli/cache` aside so the AWS CLI renews the token itself on the next call, and puts them back if renewal fails. This is the only file rolehop touches in the AWS CLI caches.
- **No injection.** Every value from `orgs.toml` is validated against strict patterns (names, HTTPS URLs, regions, 12-digit IDs, IAM role ARNs) before anything reaches `~/.aws/config`. Whitespace, control, invisible and bidirectional characters, brackets and comment characters are rejected. A `start_url` that is not an AWS access portal (`*.awsapps.com`, `*.app.aws`) gets a warning in `rolehop config check`, and `rolehop console` refuses to open it, so a shared `orgs.toml` cannot send you to a look-alike sign-in page. Then, as a second line of defense, every value and section name rolehop writes to `~/.aws/config` is checked again: none can add a line such as `credential_process` or `endpoint_url`, whatever its origin. Data from the access portal is checked too: account IDs must be 12 digits, and names are cleaned before they are shown.
- **Clean terminal output.** Everything rolehop prints goes through one filter that removes control characters, so a name from the portal or an error from AWS cannot move the cursor, rename the terminal window or hide text.
- **Safe writes.** Validated output is parsed as INI, written atomically with mode `0600`, with a timestamped backup, and only inside `rolehop`'s own blocks. `orgs.toml`, shell rc files and agent settings are also written atomically and keep their permissions and symlinks, so an interrupted write never leaves them half-written. Backups are always private (`0600`). The one exception is a file mounted on its own, as dev containers do: it cannot be replaced, so it is written in place.
- **Only its own changes.** Uninstalling removes only what rolehop added: the deny rules it recorded as added and that rolehop itself ships (rules you had before stay, even if the record was edited), and rules files it wrote, which carry a marker line. A rules file you wrote yourself is never replaced or deleted, even if it mentions rolehop, and a rules file rolehop wrote is backed up before it is removed, in case you edited it.

## Guardrails for AI agents

Agents get three layers. None of them is a sandbox; together they make an accident or a prompt injection much harder.

1. **Rules** tell the agent to use profiles, never read `~/.aws`, never print credentials, and stop when the session expires.
2. **Claude Code deny rules** in `~/.claude/settings.json` block the obvious forms: `aws configure export-credentials`, `aws configure get` of a secret key, `aws sso get-role-credentials`, `aws --debug` and its abbreviations, `aws configure set`, `aws iam create-access-key`, `aws sts assume-role` / `get-session-token`, interactive logins, `direnv allow`/`permit`/`grant`/`edit`, `rolehop agent uninstall`, `aws history show`, reading or editing `~/.aws`, editing Claude Code's settings, rolehop's deny record or Codex's hooks with the Edit tool, also with options before the subcommand. Claude Code documents that these rules match the start of a command and are not a security boundary.
3. **The command guard** (`rolehop hook pre-tool`, for Claude Code's Bash and Monitor tools and for Codex) runs before every shell command. It reads the command like a shell would: quotes, escapes and line continuations are resolved (`a\ws`, `exp""ort`, `aws sso lo''gin`, `ex\⏎port`), comments are dropped, redirections are understood (`>file`, `2>&1`, `< file`), and it looks into `bash -c`, `sh -c`, `fish -c`, `script -c`, `eval`, `env -S`, `find -exec`, `$(…)` and backticks (also inside double quotes), process substitution `<(…)`, here-strings and here-documents fed to a shell or to `source`, `function` bodies, `trap`, `python -m awscli`, and through wrappers such as `sudo`, `su -c`, `runuser`, `flock`, `env`, `stdbuf`, `setsid`, `timeout`, `xargs`, `ionice`, `taskset`, `strace`, `unshare`, `nocorrect`, `repeat`, `rolehop run --`, `uvx --from`, `pipx run --spec`, `.exe` names on WSL, full paths, zsh's `=aws` and globs in the program name (`/usr/bin/a?s`). It follows `cd` and the working directory the agent reports. It refuses, with a reason the agent sees:
    - commands that print or create credentials: `aws … configure export-credentials`, `aws … configure get` of a secret key, `aws … sso get-role-credentials`, `aws iam create-access-key` / `create-service-specific-credential` / `create-login-profile`, `aws sts assume-role` / `assume-root` / `get-session-token` / `get-federation-token`, `aws history show` (it replays logged requests), and any `aws … --debug` (or `--deb`, `--d`…), which logs request headers with the SSO token;
    - any command that reaches into `~/.aws` beyond reading `config`: `~/.aws/sso`, `~/.aws/cli/cache`, `~/.aws/credentials`, the whole folder, globs such as `~/.a*/sso`, names built at run time (`~/$d/credentials`, `~/.{aws,x}`), input redirections (`< ~/.aws/credentials`), `find ~/.aws/sso …`, also from inside `~/.aws` and inside a Python one-liner. Listing names (`ls`, `stat`) is allowed only when nothing reuses the output;
    - changes to `~/.aws/config` (`aws configure set`/`import`, `>>`, `tee`, `sed -i`, editors, copying over it), which could point AWS tools at another server;
    - variables that point AWS tools at another server, configuration or certificate (`AWS_ENDPOINT_URL*`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_DATA_PATH`, `AWS_CA_BUNDLE`, and `SSL_CERT_FILE`-style bundles on AWS commands), wherever they are set: prefixes, `export`, `printf -v`, or written to `~/.zshenv` or `$CLAUDE_ENV_FILE`. A service endpoint (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_S3`…) is allowed only for fakes such as LocalStack, recognized by dummy static keys (`AWS_ACCESS_KEY_ID=test`) or `--no-sign-request`, so SSO is not involved; `AWS_ENDPOINT_URL_SSO` and `_SSO_OIDC` are never allowed. Proxies are allowed too (`HTTPS_PROXY`): TLS keeps the token private through a proxy unless the certificate is replaced, which is what the bundle check stops;
    - sign-ins, which need you in the browser: `rolehop login`, `rolehop run --login`, `rolehop refresh --login`, `awslogin`, `aws sso login`, `aws login`, `aws configure sso` / `sso-session`;
    - changes to the guard itself: `rolehop agent uninstall`, `rolehop uninstall`, `rolehop hook`, `rolehop _mark`, writing to the agents' settings, hooks or rules files, to shell startup files (`~/.zshrc`, `~/.bashrc`, `$BASH_ENV`, `$CLAUDE_ENV_FILE`) or direnv's approvals, and removing, replacing or reinstalling rolehop itself;
    - on Codex, interactive shells and interpreters (`bash`, `python3` with no script): Codex can type into a running program without any hook, which would bypass the guard.

    Besides parsing, the guard always checks the text of the words that run as commands, and when part of a command is built at run time (`$(…)`, `$'…'`, `${…}`, `eval`, inline `python -c`/`node -e`/`perl -e` code, `xargs`, nesting deeper than six levels) it checks the whole command line, refusing it if it mentions any of the above. Text in quotes or written to a file (`git commit -m "…aws sso login…"`, a here-document sent to `cat`) is not treated as a command, and paths inside commit messages and `echo` are text. Commands longer than 32,000 characters, with more than 4,000 chained parts or substitutions, or with more than 200 `eval`s are refused if they mention AWS or a protected file at all: parsing them could make the hook time out, and agents run a command when its hook times out. Parsing time is linear. If the guard itself fails on a command that mentions AWS or a protected file, the command is refused; any other command runs. rolehop does not make a crashed hook block everything (Claude Code's `onFailure: block`): uninstalling or upgrading rolehop would then lock you out of your agent. On Codex, approve the new hooks with `/hooks`.

    Known limits: the guard reads command lines, not what a program does once it runs (a script that builds `"export-" + "credentials"` itself is out of its reach), and it refuses a few harmless commands rather than guess, such as a literal search for `'.aws/sso'` or a path built from a variable in the home folder. Run that kind of command yourself.

For a hard boundary, you can also turn on your agent's sandbox. rolehop does not turn it on for you: not every agent has one, and Claude Code's sandbox hides `~/.aws` from sandboxed commands, so the agent's own `aws` commands stop working too. If your agent only needs AWS through a pipeline, set `"sandbox": {"allowUnsandboxedCommands": false}` so commands cannot retry outside it.

## Where the token can go

- **The access portal address is fixed.** There is no environment variable to change it (older versions had `ROLEHOP_PORTAL_ENDPOINT`, now ignored), so a repository's `.envrc` or an agent cannot send your SSO token to another server. The same goes for the release feed `rolehop upgrade` reads (`ROLEHOP_RELEASES_URL` is ignored). The test suite injects its local mock servers directly.
- **rolehop's own `aws` processes** (session checks, sign-in, token renewal) run without `AWS_ENDPOINT_URL*` and with `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`, so neither a variable nor an `endpoint_url` in `~/.aws/config` can redirect the token through them.
- **Proxies and custom certificate bundles** (`HTTPS_PROXY`, `SSL_CERT_FILE`) are still honored for rolehop itself, because corporate networks need them; the command guard refuses certificate bundles when an agent sets them for an AWS command.

## Supply chain

- **Pinned CI.** Every GitHub Action in the workflows is pinned to a full commit SHA, and Dependabot proposes updates. Workflows pin the uv version, install from the lockfile (`uv run --locked`), have least-privilege permissions, never keep git credentials, and never expand `${{ }}` inside scripts. The release jobs do not use the build cache.
- **Separated signing.** In the release workflow, lint and tests run in a job without signing permissions. The job that can sign only checks that the tagged commit is on `main` and builds with the pinned backend.
- **Pinned build backend.** `uv build` uses `build-constraints.txt`: exact versions of hatchling and its dependencies, with hashes.
- **Provenance.** Releases are built by GitHub Actions from the tagged commit, which must match the package version. Each wheel and sdist gets a signed build provenance attestation (Sigstore) and is listed in `SHA256SUMS`.
- **Verified upgrades.** `rolehop upgrade` accepts only `vX.Y.Z` releases with a `rolehop-<version>-py3-none-any.whl` file downloaded over HTTPS from exactly `github.com/escobarjsa/rolehop/releases/download/` (no `..`, encoded or not, no look-alike host), checks its SHA-256 against both the GitHub asset digest and `SHA256SUMS`, and installs only the verified file. A release without a wheel is refused, and when rolehop cannot install by itself it explains how to verify the file by hand: nothing is ever installed unverified. The checksums protect the download; they come from the same release, so the attestation (`gh attestation verify`) is what proves who built it.
- **Protected main branch.** Changes land through pull requests that must pass CI; force pushes and deletion are blocked.
- **No runtime dependencies.** Nothing outside the Python standard library is installed with rolehop.

## How it is tested

`tests/test_security.py` turns each point above into deterministic checks that run in CI on every pull request. When one fails, the code has to change, not the test.

| Threat | What the tests check |
|---|---|
| The SSO token leaks | It never appears in the output (including `--verbose`), in errors, or in any file, for `discover`, `refresh` and `doctor`. No variable named like a token or credential is passed to a function that prints. |
| An override sends secrets or code elsewhere | Environment variables cannot change the portal or the release feed; the injected test addresses must be local. Portal redirects are refused, and rolehop's `aws` processes ignore endpoint overrides from the environment and from `~/.aws/config`. |
| A tampered release is installed | Wheels with another name, a path (`../`, `/home/…`), another host or plain `http`, odd tags and releases without a wheel are refused. `aws` processes started by rolehop get no endpoint overrides. |
| Injection into `~/.aws/config` | Fifteen payloads (`credential_process` and `endpoint_url` lines, newlines, `\r`, `]`, `#`, `;`, NUL, ESC, DEL, Unicode line separators…) in every `orgs.toml` field, assumed roles included, are either rejected or leave no trace in the output; a value that slips past validation is still refused when the block is rendered. |
| A look-alike sign-in page | A `start_url` outside `*.awsapps.com` and `*.app.aws` gets a warning, and `rolehop console` refuses to open it. |
| Hostile portal data | Escape sequences in account names never reach the terminal, and a malformed account ID never reaches the TOML that `discover` prints. |
| Terminal escape injection | No control or bidirectional characters survive any `ui` output function. |
| Broken or hijacked hook command | Install paths with spaces and shell characters are quoted. |
| World-readable files | `~/.aws/config`, `orgs.toml` and their backups are `0600`, and backups are created private, not made private afterwards. Invalid values are never written to `orgs.toml`. |
| A hook hangs or crashes the agent | Deeply nested JSON, binary data, 5 MB of output and pathological commands return in under 5 seconds with exit code 0. |
| The agent reads, prints or creates credentials | The guard blocks 233 forms found by four audits (shell syntax, wrappers, substitutions, encodings, here-documents, functions, `--debug` abbreviations, credential-minting calls, config changes, endpoint and certificate variables, cache paths, globs and built names, redirections, self-protection) and lets 50 ordinary commands through, including quoted text, commit messages, LocalStack with dummy keys and proxies. A crash of the guard on a sensitive command blocks it. It covers Claude Code's Monitor tool, interactive programs on Codex, and the working directory the agent reports. Parsing time stays linear on adversarial inputs of 40 KB to 2 MB, and commands too long or with too many parts to parse are refused when they mention AWS or a protected file. |
| A stale "session expired" mark is cleared | `aws --version`, `aws configure list`, `terraform fmt`, `rolehop list` or a grep never clear it; real AWS calls do. |
| Uninstall removes too much | Your own deny rules (also when rolehop's record lists them) and your own `aws.md` (even one that mentions rolehop) survive install and uninstall; an edited rules file is backed up before removal. Credentials left by an interrupted renewal are cleaned up. |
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
