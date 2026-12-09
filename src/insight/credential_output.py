"""Deliver a new API credential to an exclusive private file before its transaction commits.

The descriptor stays open through commit. Incomplete delivery is cleared through that descriptor, never
by unlinking a path which another process could have replaced. A complete durable file survives a commit
error because a lost acknowledgement can mean the key is already active. Check inventory before retrying.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class _TokenFile:
    descriptor: int
    parent: int
    name: str
    _persisted: bool = field(default=False, init=False)

    def _check(self) -> None:
        opened = os.fstat(self.descriptor)
        named = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(named.st_mode)
            or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_nlink != 1
        ):
            raise ValueError(
                'The token file must stay a private regular file with one link at its chosen path'
            )

    def store(self, token: str) -> None:
        """Write all bytes and persist the file and directory before authorizing the new credential."""
        self._check()
        data = (token + '\n').encode('ascii')
        while data:
            written = os.write(self.descriptor, data)
            if written <= 0:
                raise OSError('Could not finish the token file')
            data = data[written:]
        os.fsync(self.descriptor)
        os.fsync(self.parent)
        self._check()
        self._persisted = True


def _parent_directory(path: Path) -> tuple[int, str]:
    if os.name != 'posix':
        raise ValueError('Private token files require POSIX file permissions; use the Linux container')
    if not path.name or path.name == '-' or '..' in path.parts or path.anchor not in ('', '/'):
        raise ValueError('Choose a new --token-file path without parent traversal or a standard-output alias')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(path.anchor or '.', flags)
    try:
        for part in path.parts[bool(path.anchor) : -1]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor, path.name


@contextmanager
def private_token_file(path: Path) -> Iterator[_TokenFile]:
    """Reserve a mode-0600 file without following any symlink or overwriting an existing name."""
    parent, name = _parent_directory(path)
    descriptor: int | None = None
    try:
        descriptor = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent
        )
        os.fchmod(descriptor, 0o600)
        output = _TokenFile(descriptor, parent, name)
        output._check()
        try:
            yield output
        except BaseException:
            # Keep a durable token for recovery: the server may have committed before its reply was lost.
            # Partial-delivery cleanup uses only the owned descriptor, never a replaceable pathname.
            if not output._persisted:
                with suppress(OSError):
                    os.ftruncate(descriptor, 0)
                    os.fsync(descriptor)
            raise
    finally:
        if descriptor is not None:
            with suppress(OSError):
                os.close(descriptor)
        with suppress(OSError):
            os.close(parent)
