"""Interrupted or concurrent writes never leave the user's files, or rolehop's own state, damaged."""

from __future__ import annotations

import errno
import json
import os
import threading

import pytest
from conftest import SAMPLE

from rolehop import agents, config, files, paths, session, shellrc


def disk_full(*_args):
    raise OSError(errno.ENOSPC, "No space left on device")


# --------------------------------------------------------------------------- files.atomic_write
def test_atomic_write_failure_keeps_the_original_and_leaves_no_temporary_file(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.write_text("original")
    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(OSError):
        files.atomic_write(target, "new")
    assert target.read_text() == "original"
    assert [p.name for p in tmp_path.iterdir()] == ["f"]


def test_atomic_write_keeps_the_permissions_of_an_existing_file(tmp_path):
    target = tmp_path / "f"
    target.write_text("original")
    target.chmod(0o640)
    files.atomic_write(target, "new")
    assert target.read_text() == "new" and target.stat().st_mode & 0o777 == 0o640


def test_atomic_write_applies_an_explicit_mode(tmp_path):
    target = tmp_path / "f"
    target.write_text("original")
    target.chmod(0o644)
    files.atomic_write(target, "new", mode=0o600)
    assert target.stat().st_mode & 0o777 == 0o600


def test_atomic_write_follows_symlinks(tmp_path):
    real, link = tmp_path / "real", tmp_path / "link"
    real.write_text("original")
    link.symlink_to(real)
    files.atomic_write(link, "new")
    assert link.is_symlink() and real.read_text() == "new"


def test_atomic_write_to_a_bind_mounted_file_writes_in_place(tmp_path, monkeypatch):
    """Dev containers mount single files (~/.claude/settings.json): they cannot be replaced, only written."""
    target = tmp_path / "f"
    target.write_text("original")

    def busy(*_args):
        raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(os, "replace", busy)
    files.atomic_write(target, "new")
    assert target.read_text() == "new"
    assert [p.name for p in tmp_path.iterdir()] == ["f"]


# --------------------------------------------------------------------------- callers
def test_agent_settings_survive_a_failed_write(tmp_path, monkeypatch):
    settings = tmp_path / "settings.json"
    settings.write_text('{"mine": 1}')
    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(OSError):
        agents.Changes(False).write(settings, '{"new": 1}', "Claude Code hooks")
    assert settings.read_text() == '{"mine": 1}'


@pytest.mark.parametrize("action", ["add", "remove"])
def test_shell_rc_survives_a_failed_write(tmp_path, monkeypatch, action):
    rc = tmp_path / ".zshrc"
    rc.write_text("# mine\n")
    if action == "remove":
        shellrc.ensure_shell_integration(home=tmp_path, shell="zsh")
    before = rc.read_text()
    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(OSError):
        if action == "add":
            shellrc.ensure_shell_integration(home=tmp_path, shell="zsh")
        else:
            shellrc.remove_shell_integration(home=tmp_path)
    assert rc.read_text() == before


def test_write_orgs_keeps_a_symlinked_config(sample):
    """orgs.toml is often a symlink into a dotfiles repository."""
    _, p = sample
    real = p.tmp / "dotfiles-orgs.toml"
    real.write_text(SAMPLE)
    p.orgs.unlink()
    p.orgs.symlink_to(real)
    orgs = config.load_orgs()
    orgs[0]["portal_session_hours"] = 12
    config.write_orgs(orgs)
    assert p.orgs.is_symlink() and "portal_session_hours = 12" in real.read_text()


# --------------------------------------------------------------------------- session state
def test_concurrent_state_writes_lose_nothing(env):
    """Several agents' hooks and `rolehop login` can write the same organization's state at once."""
    session.write_state("acme", last_login="2026-01-01T00:00:00+00:00")
    failures: list[BaseException] = []

    def writer(key: str) -> None:
        try:
            for i in range(40):
                session.write_state("acme", **{key: i})
        except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
            failures.append(exc)

    threads = [threading.Thread(target=writer, args=(f"k{n}",)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not failures
    assert session.read_state("acme") == {"last_login": "2026-01-01T00:00:00+00:00", **{f"k{n}": 39 for n in range(4)}}


def test_state_survives_a_failed_write(env, monkeypatch):
    session.write_state("acme", last_login="x")
    monkeypatch.setattr(os, "replace", disk_full)
    with pytest.raises(OSError):
        session.write_state("acme", blocked=True)
    assert json.loads(session.state_file("acme").read_text()) == {"last_login": "x"}
    assert [f.name for f in paths.STATE_DIR.glob("*.json")] == ["acme.json"]


def test_damaged_state_is_ignored(env):
    paths.STATE_DIR.mkdir(parents=True)
    session.state_file("acme").write_text("[]")
    assert session.read_state("acme") == {}
    session.write_state("acme", blocked=True)
    assert session.read_state("acme") == {"blocked": True}


# --------------------------------------------------------------------------- backups
def test_backup_copies_the_content_and_permissions(tmp_path):
    target = tmp_path / "config"
    target.write_text("mine")
    target.chmod(0o600)
    copy = files.backup(target)
    assert copy.read_text() == "mine" and copy.stat().st_mode & 0o777 == 0o600
    assert copy.parent == tmp_path and copy.name.startswith("config.bak-")


def test_backups_keep_the_original_and_the_latest_five(tmp_path):
    """The first backup is the file as it was before rolehop touched it: the one nobody can recreate."""
    target = tmp_path / "config"
    target.write_text("now")
    for day in range(10, 20):
        (tmp_path / f"config.bak-202601{day}-120000").write_text(str(day))
    new = files.backup(target)
    left = sorted(p.name for p in tmp_path.glob("config.bak-*"))
    assert left == ["config.bak-20260110-120000", *(f"config.bak-202601{d}-120000" for d in range(16, 20)), new.name]


def test_backups_never_delete_files_rolehop_did_not_name(tmp_path):
    target = tmp_path / "config"
    target.write_text("now")
    mine = ["config.bak-before-migration", "config.bak-2026", "config.bak", "other.bak-20260101-120000"]
    for name in mine:
        (tmp_path / name).write_text("keep")
    for day in range(10, 20):
        (tmp_path / f"config.bak-202601{day}-120000").write_text("x")
    files.backup(target)
    assert all((tmp_path / name).exists() for name in mine)


def test_two_backups_in_the_same_second_keep_the_older_content(tmp_path, monkeypatch):
    target = tmp_path / "config"
    monkeypatch.setattr(files, "_stamp", lambda: "20260101-120000")
    target.write_text("original")
    first = files.backup(target)
    target.write_text("changed")
    assert files.backup(target) == first and first.read_text() == "original"


@pytest.mark.parametrize("what", ["aws-config", "orgs.toml", "agent", "shell"])
def test_every_writer_limits_its_backups(sample, tmp_path, what):
    cli, p = sample
    target = {"aws-config": p.aws, "orgs.toml": p.orgs, "agent": tmp_path / "AGENTS.md", "shell": p.home / ".zshrc"}[what]
    if not target.exists():
        target.write_text("# mine\n")
    for day in range(10, 20):
        target.with_name(f"{target.name}.bak-202601{day}-120000").write_text("x")
    if what == "aws-config":
        assert cli.main(["sync", "--quiet"]) == 0
    elif what == "orgs.toml":
        config.write_orgs(config.load_orgs())
    elif what == "agent":
        agents.Changes(False).write(target, "new", "rules")
    else:
        shellrc.ensure_shell_integration(home=p.home, shell="zsh")
    assert len(list(target.parent.glob(f"{target.name}.bak-*"))) == files.KEEP_BACKUPS + 1
