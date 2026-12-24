"""Backups and atomic text writes, shared by everything that modifies a file the user depends on."""

from __future__ import annotations

import datetime as dt
import errno
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path

KEEP_BACKUPS = 5


def _stamp() -> str:
    return f"{dt.datetime.now():%Y%m%d-%H%M%S}"


def backup(path: Path) -> Path:
    """Copy a file to ``<name>.bak-<timestamp>`` next to it, and delete old backups of the same file.

    The latest ``KEEP_BACKUPS`` stay, and so does the very first one: the file as it was before rolehop changed it.
    """
    copy = path.with_name(f"{path.name}.bak-{_stamp()}")
    try:  # created private (a backup can hold settings or profiles), never made private after the fact
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # two changes in the same second: the older content is the one worth keeping
        pass
    else:
        with os.fdopen(fd, "wb") as out, path.open("rb") as src:
            shutil.copyfileobj(src, out)
        stat_result = path.stat()
        os.utime(copy, ns=(stat_result.st_atime_ns, stat_result.st_mtime_ns))
    ours = re.compile(re.escape(path.name) + r"\.bak-\d{8}-\d{6}")
    backups = sorted(p for p in path.parent.iterdir() if ours.fullmatch(p.name))
    for old in backups[1:-KEEP_BACKUPS]:
        try:
            old.unlink()
        except OSError:
            pass  # tidying up must never stop the write it protects
    return copy


def atomic_write(path: Path, text: str, mode: int | None = None) -> None:
    """Replace a file's content in one step: an interrupted write leaves the old content, never half of the new one.

    Symlinks are followed (dotfiles repositories keep working). An existing file keeps its permissions unless ``mode``
    is given; a new one gets ``mode`` or the usual default for the user's umask.
    """
    target = path.resolve() if path.is_symlink() else path
    if mode is None:
        try:
            mode = stat.S_IMODE(target.stat().st_mode)
        except FileNotFoundError:
            umask = os.umask(0)
            os.umask(umask)
            mode = 0o666 & ~umask
    data = text.encode("utf-8")
    fd, name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".rolehop-tmp", dir=target.parent)  # created 0600
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.chmod(mode)
        try:
            os.replace(tmp, target)
        except OSError as exc:
            if exc.errno != errno.EBUSY:
                raise
            target.write_bytes(data)  # a file mounted on its own (dev containers) cannot be replaced, only written
    finally:
        tmp.unlink(missing_ok=True)
