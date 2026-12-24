# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.10.4] - 2026-12-24

Fixes for everything an independent audit of 1.10.3 found that a command-line guard can reach. Each one has tests in `tests/test_security.py`.

### Security
- **Here-documents could hide the rest of a command.** A delimiter quoted mid-word (`<<E"OF"`) was misread, so everything after it was skipped. The guard now reads the delimiter like the shell, checks the body as commands when the delimiter line never comes or when the body goes to a pipe or a process substitution (`> >(bash)`).
- **The guard and the shell disagreed about quotes and comments.** `$'…'` strings (with `\'` inside) are decoded like bash does, `#` after `@(`, `*(` or `name(` (extended globs, zsh qualifiers) is no longer taken as a comment, and a quote left open is refused when the command mentions AWS or a protected file.
- **Text checks could take quadratic time** on crafted input (`.a.a.a…`, `${${…`, `{{{…`, `rolehop rolehop …`), long enough to pass the hook timeout, after which agents run the command. Every pattern is linear now, and timing tests cover those shapes at 30 KB to 400 KB.
- **The LocalStack exemption could still send the SSO token elsewhere.** It now applies per `aws` call: only with keys set on the command line or `--no-sign-request`, never with `--profile` (which makes the CLI use SSO anyway), and never for other programs. A key mentioned in `echo` no longer counts.
- **File edit tools are guarded.** Claude Code's Edit, Write, MultiEdit and NotebookEdit and Codex's `apply_patch` go through the guard, which refuses edits to `~/.aws`, the agents' settings, hooks and rules (project `.claude/settings*.json` included), shell startup files, direnv's approvals and rolehop's own files. New deny rules cover `~/.local/bin/rolehop` and `awslogin`.
- **Protected paths hidden in variables or options are refused:** assignments (`f=~/.aws/credentials; cat $f`), directory options (`env -C`, `--chdir`, `uv run --directory`, `tar -C`), here-strings (`xargs cat <<< …`), printed text that is reused (`echo … | xargs cat`, `printf -v`), `cd` options, `cd -`, a `cd` to a variable and `CDPATH`, names built anywhere in a path (`cd ~ && cat .{aws,x}/credentials`) and POSIX classes (`.a[[:alpha:]]s`).
- **`aws`, `rolehop` and `direnv` subcommands or options built at run time are refused** (`aws sso $l`, `aws configure export-$c`, `aws {--debug,sts} …`, `-$x`, `D=--debug`), and so are `aws iam update-login-profile`, `reset-service-specific-credential` and a bare `aws configure`. Self-protection commands are found behind unknown wrappers too (`fakeroot rolehop agent uninstall`, `ssh host rolehop uninstall`).
- On Codex, programs that run lines read later are refused: `source /dev/stdin`, `while read l; do eval "$l"; done`, `xargs sh -c`, `awk '{system($0)}'`, `perl -ne 'system $_'`, `python -c 'exec(input())'`, `gdb`, `rlwrap`.
- rolehop's own `aws` processes drop `AWS_DATA_PATH`, which could replace the SSO endpoint rules.
- More invisible characters are rejected in `orgs.toml` and removed from output: U+00AD, U+034F, U+061C, U+180E, U+2060-U+2064, U+FEFF and tag characters.
- Commands with more than 4,000 substitutions (`$(`, backticks) or more than 200 `eval`s are checked as text, like long ones: each level is parsed again, and under load such commands came close to the hook timeout.

### Fixed
- The guard no longer blocks searches for variable names (`grep -rn AWS_ENDPOINT_URL src`, `git grep`, `rg`, `git log --grep`), messages read from a here-document (`git commit -F -`, `gh … --body-file -`), `sed` expressions such as `s/.*/x/` (a `.*` part looked like `~/.a*`), or JSON arguments to `aws`.

### Tests
- `tests/test_release.py` checks that the version agrees in `pyproject.toml`, the package, `uv.lock`, the install examples and the CHANGELOG.
- A test keeps `rolehop agent install` from ever enabling an agent sandbox.

## [1.10.3] - 2026-12-24

Fixes for everything an independent audit of 1.10.2 found, including two regressions it introduced. Each one has tests in `tests/test_security.py`.

### Security
- **Regression in 1.10.2:** a here-document marker search could take quadratic time, so a crafted command kept the guard past the hook timeout, and agents then run the command. Only the here-documents the guard skips are searched now, and commands with more than 4,000 chained parts are checked as text, like long ones.
- **Regression in 1.10.2:** any `AWS_ENDPOINT_URL*` aimed at this computer was allowed, so a local process could receive the SSO token. Service endpoints are now allowed only with dummy static keys or `--no-sign-request` (LocalStack and similar fakes); `AWS_ENDPOINT_URL_SSO` and `_SSO_OIDC` never are.
- If the guard itself crashes on a command that mentions AWS or a protected file, the command is refused instead of allowed. Other commands still run, so a bug cannot lock you out of your agent.
- The text of the words that run as commands is always checked, not only when part of the command is built at run time.
- More of the shell is understood: zsh's `=aws`, globs in the program name (`/usr/bin/a?s`), `su -c`, `runuser`, `flock`, `script` options, `trap`, `nocorrect`, `repeat`, `rolehop run -- …`, shell options that take a value, `sudo -s`/`-i`, nested `find -exec`, here-documents as input, `cd` before a relative path, and `aws` subcommands after any options.
- More credential commands are refused: `aws sts assume-root`, `aws iam create-service-specific-credential`, `aws iam create-login-profile` and `aws history show`, which replays logged requests.
- The guard protects more of itself: shell startup files (`~/.zshrc`, `~/.bashrc`, `$BASH_ENV`, `$CLAUDE_ENV_FILE`), direnv's approvals, rolehop's state and deny record, other agents' rules, and rolehop's own installation (removing, replacing or reinstalling it). Claude Code gets deny rules for editing its settings, rolehop's deny record and Codex's hooks with the Edit tool.
- Uninstalling removes only deny rules that rolehop ships, even if its record lists others.
- `orgs.toml` values with invisible or bidirectional characters are rejected. A `start_url` that is not an AWS access portal gets a warning in `rolehop config check`, and `rolehop console` refuses to open it.
- `rolehop doctor` quotes the path in the `rm` command it suggests, and `rolehop upgrade` no longer suggests an unverified install when the installer is not on the `PATH`.

### CI
- macOS runs in its own job. When GitHub has no macOS runner and cancels it, the required check still passes on the Linux results; a real failure on macOS still blocks.

### Documentation
- rolehop does not turn on an agent sandbox: not every agent has one, and Claude Code's hides `~/.aws`, which stops the agent's own `aws` commands. The security page explains when to use one.

## [1.10.2] - 2026-12-24

Fixes for everything an independent audit of 1.10.1 found. Each one has tests in `tests/test_security.py`.

### Security
- **`orgs.toml` could inject lines into `~/.aws/config`** through the `region` of an `[[org.assume_roles]]` entry, which was not validated: a shared `orgs.toml` could add `credential_process` (runs a command) or `endpoint_url` (sends the SSO token elsewhere). The field is now validated, and every value and section name written to `~/.aws/config` is checked again before writing, whatever its origin.
- The SSO token could still be redirected through configuration. The guard now refuses `aws configure set`/`import`, any change to `~/.aws/config` (redirections, `tee`, `sed -i`, editors, copying over it) and `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` or `AWS_DATA_PATH`. It finds endpoint and certificate variables wherever they are set (quoted names, `export`, `printf -v`, written to `~/.zshenv` or `$CLAUDE_ENV_FILE`), for any program. rolehop's own `aws` processes also ignore `endpoint_url` from `~/.aws/config`.
- There is no environment variable to change the access-portal address or the release feed anymore: `ROLEHOP_PORTAL_ENDPOINT` and `ROLEHOP_RELEASES_URL` are ignored, so not even a local process can receive the token or choose the wheel. The test suite injects its mock servers directly.
- A path-matching pattern took quadratic time: a 99,000-character command could keep the guard busy for over a minute, longer than the hook timeout, and agents then run the command. Path matching is now linear, each command is preprocessed and tokenized once, timing tests cover inputs from 30 KB to 2 MB, and commands over 32,000 characters are refused when they mention AWS instead of being allowed.
- `aws --deb` and other abbreviations of `--debug` are blocked, in the guard and in the deny rules.
- The guard now reads more of bash correctly: line continuations inside words, comments, here-document markers in quotes or comments, here-documents fed to `source` or to a shell without a space (`bash<<EOF`), file-descriptor redirections (`2>&1 aws …`), `$'…'` and `${…}`/`$()` inside words, `$(…)` inside double quotes, backticks and brace expansion as the command, process substitution `<(…)`/`>(…)`, functions, `env -S`, and nesting beyond six levels. When part of a command is built at run time, its text is checked instead, including inline `python -c`, `node -e` and `perl -e` code.
- More ways into `~/.aws` are refused: input redirections (`< ~/.aws/credentials`), `find ~/.aws/sso …`, file names produced by `ls` inside a substitution, and paths built at run time (`~/$d/credentials`, `~/.a${x}ws`, `~/.{aws,x}`, `cd "$(echo ~/.aws)"`).
- `direnv permit`, `direnv grant` and `direnv edit` (which approve an `.envrc` like `direnv allow`) are refused.
- Commands that create credentials are refused: `aws iam create-access-key`, `aws sts assume-role` (and its SAML and web-identity forms), `get-session-token`, `get-federation-token`, `cognito-identity get-credentials-for-identity`. So are the new sign-in commands `aws login` and `aws configure sso-session`. More wrappers are understood: `uvx --from`, `pipx run --spec`, `python -I -m awscli`, `env -C`, `exec -a`, `ionice`, `chrt`, `taskset`, `strace`, `ltrace`, `unshare`, `nsenter`, `firejail`, `gdb`, `valgrind`; `tmux`, `screen`, `at` and `systemd-run` are checked as text.
- On Codex, interactive shells and interpreters started with no script are refused: Codex can type into a running program (`write_stdin`) without any hook.
- The guard protects itself: `rolehop agent uninstall`, `rolehop uninstall`, `rolehop hook` and writes to the agents' settings, hooks or rules files are refused, with matching deny rules.
- `rolehop upgrade` checks download addresses exactly (scheme, host, path, `..` encoded or not), and when it cannot install by itself it explains how to verify the file by hand instead of suggesting an unverified install.
- Only rolehop's own hook commands (`<path>/rolehop hook …`) are replaced or removed in agent settings; a user's hook that merely mentions rolehop stays.
- `settings.toml` is written atomically and keeps a symlink.

### Fixed
- The guard no longer blocks LocalStack (`AWS_ENDPOINT_URL=http://localhost:4566`), proxies (`HTTPS_PROXY=… terraform plan`), `aws configure get credential_process`, `xargs` pipelines that only search for text, paths mentioned in commit messages, PR bodies or `echo`, nor `aws s3 sync --delete`.
- The Claude Code deny rule `Bash(aws configure get *)`, which also blocked `aws configure get region`, is replaced by rules for secret keys only, when rolehop recorded that it added it.

## [1.10.1] - 2026-12-24

Fixes for everything an independent audit of 1.10.0 found. Each one has tests in `tests/test_security.py`.

### Security
- `aws --debug` prints every request header, including the SSO access token and role credentials. The command guard now refuses any `aws` command with `--debug`, Claude Code gets deny rules for it, and the agent rules forbid it.
- Environment variables could still send the SSO token elsewhere: the `aws` processes rolehop starts (session checks, sign-in, token renewal) no longer receive `AWS_ENDPOINT_URL*`, and the guard refuses AWS commands that set `AWS_ENDPOINT_URL*`, `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`, `AWS_CA_BUNDLE`, `SSL_CERT_FILE`/`SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE` or `CURL_CA_BUNDLE`.
- The command guard now reads commands like a shell: quotes and escapes are resolved (`\aws`, `a\ws`, `exp""ort-credentials`, `lo''gin`), redirections without spaces (`>file`) are understood, `.exe` names (WSL) are recognized, and it looks through `stdbuf`, `setsid`, `find -exec`, `script -c`, `dash`/`ksh`/`fish`/`busybox sh -c`, here-strings and here-documents fed to a shell, commands piped into a shell, `$VAR` programs, `python -m awscli` and `pipx run`. It follows `cd` and the working directory the agent reports, and catches `~/.aws` globs (`~/.a*/sso`, `~/.aws/credential?`), whole-folder reads (`tar`, `cp -r`, `grep -r ~/.aws`), `$HOME` and `${HOME:-…}` spellings, `rolehop refresh --login` and `aws configure sso`.
- The guard also covers Claude Code's Monitor tool, which runs shell commands too.
- Parsing a huge command could take minutes, long enough for the agent to give up on the hook and run the command. Parsing is now linear, and commands over 100,000 characters are only searched as text.
- `rolehop upgrade` no longer falls back to an unverified install from git when a release has no wheel, and refuses release tags other than `vX.Y.Z`.
- A rules file (`aws.md`) is rolehop's only if it carries rolehop's marker line or starts like the rules of an older version; mentioning rolehop is not enough. Rules files are backed up before uninstall removes them.
- Backups are created private, instead of being copied and then restricted.
- Role credentials left in `~/.aws/cli/cache` by a token renewal that was killed halfway are removed by the next renewal.
- `orgs.toml` is validated with the same rules as `sync` before every write, so the wizard can no longer save values that `sync` would refuse.
- CI and release workflows pin the uv version, install from the lockfile (`uv run --locked`), and the release jobs do not use the build cache.

### Fixed
- The guard no longer blocks legitimate commands that only mention a credential command in quoted text (`git commit -m "…; aws sso login …"`, `gh pr create --body …`) or in a here-document written to a file, nor `ls ~/.aws/sso/cache` or `aws configure get region`.

## [1.10.0] - 2026-12-23

A security review of the whole tool. Every point below is covered by `tests/test_security.py`; [Security](https://escobarjsa.github.io/rolehop/reference/security/#how-it-is-tested) lists what is tested.

### Security
- `ROLEHOP_PORTAL_ENDPOINT` (and the legacy `AWSORG_PORTAL_ENDPOINT`) could send the SSO access token to any server, for example from a repository's `.envrc`. It is now accepted only for addresses on this computer, and access-portal requests never follow redirects.
- `ROLEHOP_RELEASES_URL` could make `rolehop upgrade` install a package from anywhere, with checksums chosen by the same server. It is now accepted only for addresses on this computer, and upgrades accept only `rolehop-<version>-py3-none-any.whl` files from this repository's GitHub releases (no other names, paths, hosts or `http`).
- New command guard for Claude Code and Codex (`rolehop hook pre-tool`, a `PreToolUse` hook): it refuses commands that print credentials or read `~/.aws/sso`, `~/.aws/cli/cache` or `~/.aws/credentials`, sign-ins and `direnv allow`, also behind `sudo`, `env`, `bash -c`, `eval`, full paths or options before the subcommand, which deny rules cannot see. Run `rolehop agent install` to add it; on Codex, approve it with `/hooks`.
- More Claude Code deny rules cover options before the subcommand (`aws --profile x configure export-credentials`, `rolehop -v login`) and the internal `rolehop _mark`.
- `rolehop uninstall` no longer removes deny rules you had written yourself: rolehop now records which rules it added and removes only those. After an install made with an older version, the rules are kept.
- `rolehop agent install` no longer overwrites, and `uninstall` no longer deletes, an `aws.md` rules file you wrote yourself.
- Everything rolehop prints is cleaned of control characters, so names from the access portal or errors from AWS cannot inject terminal escape sequences. Portal data is validated: account IDs must be 12 digits.
- `orgs.toml` values with control characters are rejected.
- A "session expired" mark is cleared only by a real AWS call, not by `aws --version`, `aws configure list`, `terraform fmt`, `rolehop list` or a command that merely mentions `AWS_PROFILE=`.
- Backups are always private (`0600`).
- The hook commands written into agent settings are quoted, so an install path with spaces (for example `/Users/First Last`) no longer breaks them.
- Release workflow: lint and tests run in a job without signing permissions, the build backend is pinned with hashes (`build-constraints.txt`), and only commits on `main` are released. The CI summary step no longer expands `${{ }}` inside a script.
- The test suite cannot reach the network or the real state folder.

### Changed
- CI tests every Python version (3.11-3.13) on Linux and Python 3.13 on macOS. GitHub repeatedly could not provide three macOS runners at once, so the required check failed for lack of machines rather than code.

## [1.9.0] - 2026-12-17

### Added
- `rolehop console <profile>` opens the AWS console of that account and role in your browser, through an access portal shortcut link. `--to URL` goes to a specific page and `--url` prints the link. No credentials are involved. It opens the Windows browser on WSL.
- Warning before the session ends: with an estimated 30 minutes or less left, `rolehop status` shows the command that renews it, and the hook tells the AI agent once per login. The hook needs a login made with this version.

### Changed
- The agent hook is several times faster: it no longer loads the whole CLI after every shell command. Other commands start faster too.
- Old backups are cleaned up. For each file, rolehop keeps the first backup (the file as it was before rolehop changed it) and the latest five. Only files with rolehop's own `.bak-YYYYmmdd-HHMMSS` names are deleted.

### Fixed
- Two changes to the same file within one second no longer overwrite the first backup.
- `rolehop upgrade` says when the installed version is newer than the latest release, instead of calling the older release the latest version.

## [1.8.2] - 2026-12-17

### Security
- The documentation and `rolehop doctor` no longer suggest `uv tool install rolehop`. rolehop is not on PyPI yet, so the command failed, and anyone could have published a package with that name. Install from the GitHub release; `doctor` now suggests `rolehop upgrade --force`, which verifies the checksum.

### Fixed
- The session-expired hook missed AWS commands behind `sudo`, `env`, `xargs`, `bash -c`, `uv run`, `npx` and similar, with a full path (`/usr/local/bin/aws`), after `then`, `do` or `!`, or on the second line of a multi-line command. It also reads quoted profiles (`AWS_PROFILE="acme-prod-admin"`).
- Hooks and `rolehop login` writing the state of the same organization at once could lose the time of the last login, which `rolehop run --max` needs. Writes are now atomic and serialized.
- An interrupted write can no longer leave `~/.claude/settings.json`, other agent files or your shell rc half-written.
- Rewriting `orgs.toml` (`init`, `refresh`, `remove`) keeps it as a symlink if it was one, and keeps keys rolehop does not know inside organizations, accounts and assumed roles.

### Changed
- `rolehop sync` and `rolehop doctor` warn about unknown keys in `orgs.toml`, with a suggestion, and about a `default_role` that no account has. Both were silently ignored.
- The hook also detects expired sessions in scripts and tools that may call AWS (`python`, `node`, `make`, `helm`, `pulumi`…), only from the specific SSO messages.

## [1.8.1] - 2026-11-24

### Fixed
- `refresh` and `discover` no longer fail with *the token has expired* while the portal session is still open. The access-portal token is shorter-lived and the AWS CLI only renews it when it needs it; rolehop now moves one role's cached credentials aside so the next call makes the CLI renew it with its refresh token (putting them back if renewal fails), then retries. A token expiring within 5 minutes is renewed before long reads.
- `login` no longer reports an active session when the access-portal token cannot be renewed; it signs in again.
- Network or HTTP errors from the access portal no longer suggest signing in (`→ run: rolehop doctor`), and never trigger the renewal.
- `doctor` (offline) reports an expired-but-renewable token as information, not a warning.

## [1.8.0] - 2026-11-23

### Added
- **Languages:** every message, prompt, error and `--help` text is available in English, Spanish and Portuguese. Choose with `rolehop language es|pt|en|auto` (saved in `~/.config/rolehop/settings.toml`), `ROLEHOP_LANG`, or `--lang` for one run; otherwise the system locale is used. `--json` output, agent rules and hook instructions stay in English on purpose.
- `--no-color` (and `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb` support); `sync --diff`.
- Unknown commands get a suggestion (`Did you mean: rolehop status?`).

### Changed
- **Clearer output** following clig.dev: every problem is followed by the exact command that fixes it (`→ run: rolehop sync`), aligned columns, paths shown with `~`, a single shared fix when several organizations need the same command, colors only in a terminal (green done, yellow action needed, red failed), dry runs end with the command to apply them, and technical details moved to `--verbose`.
- `rolehop status` now detects organizations whose profiles were never written to `~/.aws/config` and asks for `rolehop sync` instead of showing the raw AWS error. It also tells apart "not signed in", "session expired", a revoked role (`→ run: rolehop refresh <org>`) and network problems.
- `status --json` results always have the same keys and a new stable `code` field; `doctor --json` is always English; `sync` prints a summary by default (the full diff with `--dry-run` or `--diff`).
- Global options (`--lang`, `--no-color`, `-v`) also work after the subcommand; option abbreviations are rejected.
- `run` failures go to stderr and suggest `rolehop run --login --max <duration>`; `uninstall` lists only what is actually installed and `--purge` also removes `settings.toml`.
- In `agent list --json`, Kiro's name is now just "Kiro".

## [1.7.0] - 2026-11-16

### Changed
- `rolehop login` is now the documented command to sign in. Messages, hook instructions, agent rules, `doctor` fixes and the documentation say `rolehop login <org>`. `awslogin` stays as an identical shortcut, so existing habits and scripts keep working.

## [1.6.0] - 2026-11-16

### Added
- `rolehop doctor [--json] [--online]`: checks the AWS CLI version, `PATH`, leftovers from older versions, `orgs.toml`, whether `~/.aws/config` is in sync, static credentials in the environment, sessions, the shell block and AI agent rules, and prints the exact fix for each problem.
- `rolehop completion {bash,zsh,fish}`: shell completion for subcommands and flags, plus organization, account and profile names from `orgs.toml`.
- `-v/--verbose` (or `ROLEHOP_DEBUG=1`): debug output with the commands run, files written and URLs requested (never tokens).

### Security
- `rolehop upgrade` downloads the wheel and verifies its SHA-256 against the GitHub asset digest and the release's `SHA256SUMS` before installing the verified file.
- Releases include `SHA256SUMS` and a signed build provenance attestation (`gh attestation verify`).
- Every GitHub Action is pinned to a commit SHA; `main` is protected (pull requests with passing CI, no force pushes).

### Changed
- The CLI module was split into focused modules (`paths`, `config`, `awsconfig`, `session`, `portal`, `wizard`, `doctor`, `completion`, `ui`).
- CI runs `mypy` and enforces at least 85% test coverage (branch coverage); the test suite grew to 136 tests.

## [1.5.0] - 2026-11-12

### Changed
- **Everything is now in English**: CLI messages, prompts, errors, help texts, the rules installed into AI agents, the `orgs.toml` template, code comments, docstrings and tests. The agent rules tell agents to answer in the user's own language.
- Managed markers are now written in English (`managed by rolehop, do not edit`). Markers written by earlier versions (Spanish rolehop markers and `awsorg` markers) are still recognized and are replaced on the next `sync`, `setup` or `agent install`, and removed by `uninstall`.
- Yes/no prompts show `[y/N]`/`[Y/n]` and still accept `s`/`si`/`sí`.

### Added
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), issue and pull request templates, and Dependabot updates for GitHub Actions.

## [1.4.0] - 2026-11-12

### Added
- `rolehop refresh [ORG] [--prune] [--dry-run] [--login]`: re-reads accounts and permission sets from the AWS access portal with the current session, adds what was granted and, with `--prune`, removes what was revoked (never roles used by `assume_roles`). Runs `sync` automatically.
- `rolehop remove <org|org-account|profile>`: removes an organization (including its local state and cached SSO token), an account, a profile or a chained role, with confirmation.
- `rolehop uninstall [--purge]`: removes everything rolehop added to the machine (managed blocks, agent rules and hooks, shell block, state, cached SSO tokens).
- `rolehop upgrade [--check]`: updates to the latest GitHub Release with the same installer (uv or pipx).
- GitHub Releases: every `vX.Y.Z` tag publishes a Release with the wheel and sdist attached. PyPI publishing is opt-in (`PUBLISH_TO_PYPI` repository variable).

### Changed
- Agent rules: agents may run `rolehop refresh <org>` when a profile fails with `ForbiddenException` or an account is missing; pruning, removing and uninstalling only on request.

## [1.3.1] - 2026-11-06

### Fixed
- `--dry-run` no longer copies the legacy `awsorg` configuration and state.
- `setup` only reports adding the direnv hook when it actually adds it.

## [1.3.0] - 2026-11-06

### Changed
- **Renamed from `awsorg` to `rolehop`**: package, command, Python module and repository. `awslogin` is unchanged.
- Configuration moved to `~/.config/rolehop/orgs.toml` and state to `~/.local/state/rolehop/`.
- Environment variables renamed to `ROLEHOP_CONFIG`, `ROLEHOP_SSO_CACHE` and `ROLEHOP_PORTAL_ENDPOINT`.
- README and documentation rewritten in English.

### Added
- Automatic migration from `awsorg`: configuration and state are copied on first run, and legacy managed blocks in `~/.aws/config`, shell rc files, agent rules and agent hooks are adopted and replaced without duplicates. Old `AWSORG_*` variables are still honoured.
- Documentation site built with [Zensical](https://zensical.org), published to GitHub Pages.

## [1.2.0] - 2026-11-06

First release as a Python package (as `awsorg`).

### Added
- `setup`: all-in-one (shell `PATH` and direnv hook, wizard when there is no configuration, profiles, AI agents).
- `agent list|install|uninstall|rules`: rules and hooks for Claude Code, Codex, Kiro, Copilot CLI, Gemini CLI, Qwen Code, OpenCode, Amp, Pi, Devin Desktop/Windsurf and Cursor.
- `hook post-tool` and `hook cwd`: Python hooks (no `jq`), with per-agent payload formats.
- `run`: checks and renews the session before leaving an agent working; reports blocked organizations at the end.
- `awslogin` shipped as a package entry point.
- `envrc --state-var` to choose the remote-state profile variable.

### Inherited from the script versions (1.0-1.1)
- Declarative `sso-session` profiles for any number of organizations, `init` wizard with discovery through the AWS access portal API (standard library), `discover`, `status`, `login`, full validation, atomic writes, symlink support and backups.

[1.8.1]: https://github.com/escobarjsa/rolehop/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/escobarjsa/rolehop/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/escobarjsa/rolehop/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/escobarjsa/rolehop/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/escobarjsa/rolehop/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/escobarjsa/rolehop/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/escobarjsa/rolehop/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/escobarjsa/rolehop/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/escobarjsa/rolehop/releases/tag/v1.2.0
