# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
