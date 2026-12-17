"""Atomic text writes, shared by everything that modifies a file the user depends on."""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path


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
