"""`rolehop console`: AWS access portal shortcut links. No credentials involved."""

from __future__ import annotations

import subprocess

import pytest
from conftest import SAMPLE

from rolehop import console

LINK = "https://acme.awsapps.com/start/#/console?account_id=222222222222&role_name=Administrator"
CHAINED = SAMPLE + """
[[org.assume_roles]]
name = "deploy"
role_arn = "arn:aws:iam::222222222222:role/Deploy"
source = "prod-admin"
"""


@pytest.fixture
def opened(monkeypatch):
    urls: list[str] = []
    monkeypatch.setattr(console, "open_browser", lambda url: urls.append(url) or True)
    return urls


def test_opens_the_portal_link_of_the_profile(sample, opened, capsys):
    cli, _ = sample
    assert cli.main(["console", "acme-prod-admin"]) == 0
    assert opened == [LINK] and LINK in capsys.readouterr().out


def test_url_prints_only_the_link(sample, opened, capsys):
    cli, _ = sample
    assert cli.main(["console", "acme-prod-admin", "--url"]) == 0
    assert capsys.readouterr().out == LINK + "\n" and not opened


def test_destination_is_encoded(sample, opened, capsys):
    cli, _ = sample
    assert cli.main(["console", "acme-prod-admin", "--url", "--to", "https://console.aws.amazon.com/s3/home?region=a&b=c"]) == 0
    assert capsys.readouterr().out.strip() == (
        LINK + "&destination=https%3A%2F%2Fconsole.aws.amazon.com%2Fs3%2Fhome%3Fregion%3Da%26b%3Dc")


def test_role_names_are_encoded_and_a_trailing_slash_is_accepted(env, opened, capsys):
    cli, p = env
    p.orgs.write_text(SAMPLE.replace("/start", "/start/").replace('"Administrator"', '"Admin+Ops@x"'))
    assert cli.main(["console", "acme-prod-admin", "--url"]) == 0
    out = capsys.readouterr().out
    assert "/start/#/console?" in out and "role_name=Admin%2BOps%40x" in out


def test_rejects_a_destination_that_is_not_https(sample, opened, capsys):
    cli, _ = sample
    assert cli.main(["console", "acme-prod-admin", "--to", "javascript:alert(1)"]) == 2
    assert not opened and "https://" in capsys.readouterr().err


def test_unknown_profile(sample, opened, capsys):
    cli, _ = sample
    assert cli.main(["console", "nope"]) == 2
    assert not opened and "rolehop list" in capsys.readouterr().err


def test_chained_roles_point_to_their_source(env, opened, capsys):
    cli, p = env
    p.orgs.write_text(CHAINED)
    assert cli.main(["console", "acme-deploy"]) == 2
    assert not opened and "rolehop console acme-prod-admin" in capsys.readouterr().err


def test_without_a_browser_shows_the_link(sample, monkeypatch, capsys):
    cli, _ = sample
    monkeypatch.setattr(console, "open_browser", lambda url: False)
    assert cli.main(["console", "acme-prod-admin"]) == 1
    captured = capsys.readouterr()
    assert LINK in captured.out + captured.err and "→" in captured.err


# --------------------------------------------------------------------------- browsers
@pytest.fixture
def machine(monkeypatch):
    """A machine with the given programs and environment; records what is launched."""
    ran: list[list[str]] = []

    def setup(programs, *, platform="linux", wsl=False, fail=(), **environ):
        for name in ("BROWSER", "DISPLAY", "WAYLAND_DISPLAY", "WSL_DISTRO_NAME"):
            monkeypatch.delenv(name, raising=False)
        for name, value in environ.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(console.sys, "platform", platform)
        monkeypatch.setattr(console, "is_wsl", lambda: wsl)
        monkeypatch.setattr(console.shutil, "which", lambda name: f"/bin/{name}" if name in programs else None)

        class Process:
            def __init__(self, cmd, **_kw):
                ran.append(cmd)
                self.failed = cmd[0].rsplit("/", 1)[-1] in fail

            def wait(self, timeout=None):
                return 1 if self.failed else 0

        monkeypatch.setattr(console.subprocess, "Popen", Process)
        return ran
    return setup


def test_wsl_opens_the_windows_browser(machine):
    ran = machine({"rundll32.exe", "xdg-open"}, wsl=True, DISPLAY=":0")
    assert console.open_browser("https://x/?a=1&b=2")
    assert ran == [["/bin/rundll32.exe", "url.dll,FileProtocolHandler", "https://x/?a=1&b=2"]]


def test_wsl_prefers_wslview_and_falls_back(machine):
    ran = machine({"wslview", "rundll32.exe"}, wsl=True, fail=("wslview",))
    assert console.open_browser("https://x")
    assert [cmd[0] for cmd in ran] == ["/bin/wslview", "/bin/rundll32.exe"]


def test_macos_linux_and_browser_variable(machine):
    ran = machine({"open"}, platform="darwin")
    assert console.open_browser("https://x") and ran[-1] == ["/bin/open", "https://x"]
    machine({"xdg-open"}, DISPLAY=":0")
    assert console.open_browser("https://x") and ran[-1] == ["/bin/xdg-open", "https://x"]
    machine({"helper", "xdg-open"}, DISPLAY=":0", BROWSER="helper")
    assert console.open_browser("https://x") and ran[-1] == ["/bin/helper", "https://x"]


def test_wsl_without_the_windows_path(machine):
    ran = machine({console.WINDOWS_RUNDLL}, wsl=True)
    assert console.open_browser("https://x") and ran[0][0].endswith("/System32/rundll32.exe")


def test_no_browser_on_a_headless_machine(machine):
    """xdg-open could start a text browser and hang the terminal (or the agent) over SSH."""
    ran = machine({"xdg-open"})
    assert not console.open_browser("https://x") and ran == []


def test_a_browser_that_keeps_running_counts_as_opened(machine, monkeypatch):
    machine({"open"}, platform="darwin")

    class Slow:
        def __init__(self, *_a, **_kw):
            pass

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("open", timeout)

    monkeypatch.setattr(console.subprocess, "Popen", Slow)
    assert console.open_browser("https://x")
