"""Isolate each test: HOME, rolehop config, ~/.aws/config and state live in a temporary directory."""

from __future__ import annotations

import importlib
import textwrap
from pathlib import Path

import pytest

SAMPLE = textwrap.dedent("""
    [[org]]
    name = "acme"
    start_url = "https://acme.awsapps.com/start"
    sso_region = "us-east-1"
    default_role = "admin"

    [org.roles]
    admin = "Administrator"
    ro = "ReadOnly"

    [[org.accounts]]
    name = "devsecops"
    id = "111111111111"
    roles = ["admin", "ro"]

    [[org.accounts]]
    name = "prod"
    id = "222222222222"
    roles = ["admin"]
""")


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Point rolehop at temporary paths (by reloading rolehop.paths) and return (cli, paths)."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("ROLEHOP_CONFIG", str(tmp_path / "orgs.toml"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "aws-config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("ROLEHOP_SSO_CACHE", str(tmp_path / "sso-cache"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("HERDR_PANE_ID", raising=False)
    import rolehop.paths
    importlib.reload(rolehop.paths)
    from rolehop import cli
    paths = type("P", (), {
        "home": home,
        "orgs": tmp_path / "orgs.toml",
        "aws": tmp_path / "aws-config",
        "state": tmp_path / "state" / "rolehop",
        "cache": tmp_path / "sso-cache",
        "tmp": tmp_path,
    })
    return cli, paths


@pytest.fixture
def sample(env):
    cli, p = env
    p.orgs.write_text(SAMPLE)
    return cli, p


def write(path: Path, text: str) -> None:
    path.write_text(textwrap.dedent(text))


@pytest.fixture(autouse=True)
def english_by_default(monkeypatch, tmp_path_factory):
    """Tests assert English output regardless of the developer's locale; reset any --lang from a previous test.

    settings.toml always points to a temporary file, so no test can touch the developer's real settings.
    """
    import rolehop.paths
    settings = tmp_path_factory.mktemp("settings") / "settings.toml"
    monkeypatch.setenv("ROLEHOP_SETTINGS", str(settings))
    monkeypatch.delenv("AWSORG_SETTINGS", raising=False)
    monkeypatch.setattr(rolehop.paths, "SETTINGS_PATH", settings)
    state = tmp_path_factory.mktemp("state")  # never touch the real ~/.local/state/rolehop, whatever the test does
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setattr(rolehop.paths, "STATE_DIR", state / "rolehop")
    cli_cache = tmp_path_factory.mktemp("cli-cache")  # never touch the real ~/.aws/cli/cache
    monkeypatch.setenv("ROLEHOP_CLI_CACHE", str(cli_cache))
    monkeypatch.setattr(rolehop.paths, "CLI_CACHE", cli_cache)
    monkeypatch.setenv("ROLEHOP_LANG", "en")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    from rolehop import i18n
    i18n.set_language(None)
    yield
    i18n.set_language(None)


LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}


class NetworkBlocked(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tests never reach the network (CONTRIBUTING.md): only the local mock servers on 127.0.0.1 are allowed.

    A test that tries to connect anywhere else, or even to resolve a name, fails instead of silently calling AWS or GitHub.
    """
    import socket
    real_connect, real_getaddrinfo = socket.socket.connect, socket.getaddrinfo

    def connect(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if isinstance(host, str) and host not in LOCAL_HOSTS and sock.family != socket.AF_UNIX:
            raise NetworkBlocked(f"test tried to connect to {address!r}: tests must not use the network")
        return real_connect(sock, address)

    def getaddrinfo(host, *args, **kwargs):
        if host not in LOCAL_HOSTS and host is not None:
            raise NetworkBlocked(f"test tried to resolve {host!r}: tests must not use the network")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
