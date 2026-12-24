# Installation

## Requirements

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11 or newer | Uses `tomllib` from the standard library |
| AWS CLI | v2, 2.22 or newer | Handles login and credential refresh |
| OS | Linux, WSL, macOS | Windows is supported through WSL |
| direnv | optional | Only for [per-repository defaults](../guide/per-repo-defaults.md) |

## Install the package

Every [release](https://github.com/escobarjsa/rolehop/releases) attaches a ready-to-install wheel.

=== "uv (recommended)"

    ```bash
    uv tool install https://github.com/escobarjsa/rolehop/releases/download/v1.10.1/rolehop-1.10.1-py3-none-any.whl
    ```

=== "pipx"

    ```bash
    pipx install https://github.com/escobarjsa/rolehop/releases/download/v1.10.1/rolehop-1.10.1-py3-none-any.whl
    ```

=== "From git"

    ```bash
    uv tool install git+https://github.com/escobarjsa/rolehop
    # or pin a release
    uv tool install git+https://github.com/escobarjsa/rolehop@v1.10.1
    ```

!!! warning "rolehop is not on PyPI yet"

    Install it only from this repository. `uv tool install rolehop` and `pipx install rolehop` look the name up on PyPI, where a package called `rolehop` would not be this project.

This installs two commands:

`rolehop`
:   The main CLI: setup, profiles, status, agents and hooks.

`awslogin`
:   A short alias for `rolehop login`, handy for the one command you run every morning. Both are identical; the documentation uses `rolehop login`.

## Run the setup

```bash
rolehop setup
```

`setup` is an all-in-one, idempotent command. Each step can be re-run safely:

1. **Shell** - adds `~/.local/bin` to your `PATH` (zsh, bash or fish) and the direnv hook if direnv is installed, inside a marked block with a backup of your rc file.
2. **Organizations** - if `~/.config/rolehop/orgs.toml` does not exist, launches the interactive [wizard](quickstart.md).
3. **Profiles** - writes your profiles into `~/.aws/config`, only inside managed blocks.
4. **AI agents** - installs rules and hooks into the agents it detects.

!!! note "Open a new terminal"

    If `setup` tells you to open a new terminal, do it (or run `exec $SHELL`) so the updated `PATH` takes effect.

Useful flags:

```bash
rolehop setup --dry-run          # show what would change
rolehop setup --no-agents        # skip AI agent integration
rolehop setup --agent claude     # only this agent (repeatable)
```

## Shell completion

=== "zsh"

    ```bash
    echo 'eval "$(rolehop completion zsh)"' >> ~/.zshrc
    ```

=== "bash"

    ```bash
    echo 'eval "$(rolehop completion bash)"' >> ~/.bashrc
    ```

=== "fish"

    ```bash
    rolehop completion fish > ~/.config/fish/completions/rolehop.fish
    ```

Open a new terminal. `rolehop <Tab>` completes subcommands and flags, and `rolehop login <Tab>`, `rolehop status <Tab>` or `rolehop remove <Tab>` complete your organizations, accounts and profiles.

## Check the installation

```bash
rolehop doctor
```

It reports anything that is missing or out of date and prints the command that fixes it.

## Upgrade

```bash
rolehop upgrade --check     # is there a newer release?
rolehop upgrade             # install it, with the same installer you used
```

`rolehop upgrade` reads the latest [GitHub Release](https://github.com/escobarjsa/rolehop/releases), verifies the wheel's SHA-256 and reinstalls from the verified file. Your configuration and profiles are untouched. Versions older than 1.4.0 do not have this command; upgrade them once by hand:

```bash
uv tool install --force https://github.com/escobarjsa/rolehop/releases/download/v1.10.1/rolehop-1.10.1-py3-none-any.whl
```

## Verify a release

Every release ships a `SHA256SUMS` file and a signed [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) that proves the files were built by this repository's release workflow:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify rolehop-1.10.1-py3-none-any.whl --repo escobarjsa/rolehop
```

## Uninstall

```bash
rolehop uninstall           # profiles, agent rules and hooks, shell block, state and cached SSO tokens
uv tool uninstall rolehop   # then remove the command
```

`orgs.toml` is kept so you can reinstall later; add `--purge` to delete it as well.
