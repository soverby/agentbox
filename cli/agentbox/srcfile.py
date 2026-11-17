"""The one reader for prompt and command files (PLAN §2.3, "Prompt and command
files"): `run`, `schedule add`, `schedule edit`, and the job copy at a fire.

The adversary is the agent in the box: it can change anything in a `rw` mount,
also between two steps of this reader. So the reader resolves the path itself,
one name at a time, with an open descriptor for each folder (never a path
lookup after a check), and opens the file one time, `O_NOFOLLOW |
O_NONBLOCK`, relative to the checked folder. Mount rule: when the walk enters
the root of a `rw` mount of the profile, the file must end inside that root.
Mount roots are compared by device and inode, not by name.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass

from .schedule import SOURCE_MAX

MAX_LINKS = 40  # symlinks followed in one walk (the kernel's own limit on Linux)
# Folder descriptors: O_SEARCH (macOS) needs only search permission. Elsewhere
# O_RDONLY (no O_PATH: plain descriptors behave the same on every platform).
_DIR_FLAGS = (
    os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | (getattr(os, "O_SEARCH", 0) or os.O_RDONLY)
)
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

# Every open goes through this name, so a test can act between a check and
# the open that follows it (tests/unit/test_srcfile.py).
_open = os.open


class SourceError(Exception):
    """The file is refused; the text is the reason (one line)."""


@dataclass(frozen=True)
class Source:
    data: bytes  # the bytes read, the only bytes to hash, send, or store
    path: str  # the resolved absolute path of the file that was read
    rw_mount: str | None  # `host` of a rw mount that holds the file, else None


def _ident(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _kind(mode: int) -> str:
    for test, word in (
        (stat.S_ISDIR, "a folder"),
        (stat.S_ISFIFO, "a FIFO"),
        (stat.S_ISCHR, "a character device"),
        (stat.S_ISBLK, "a block device"),
        (stat.S_ISSOCK, "a socket"),
    ):
        if test(mode):
            return word
    return "not a regular file"


def _why(e: OSError) -> str:
    return e.strerror or errno.errorcode.get(e.errno or 0, str(e))


def rw_roots(profile) -> dict[tuple[int, int], str]:
    """(device, inode) of the root of each rw mount of the profile -> its `host`.
    A root that cannot be read is an error: without it the rule cannot hold."""
    out: dict[tuple[int, int], str] = {}
    for m in profile.mounts:
        if m.mode != "rw":
            continue
        root = m.host_real or os.path.realpath(os.path.expanduser(m.host))
        try:
            out[_ident(os.stat(root))] = m.host
        except OSError as e:
            raise SourceError(f"cannot check the rw mount {m.host}: {_why(e)}") from None
    return out


def _join(parent: str, name: str) -> str:
    return parent.rstrip("/") + "/" + name


def read(path: str | os.PathLike, profile) -> Source:
    """Read the file at `path` under the rules of PLAN §2.3. Raises SourceError."""
    roots = rw_roots(profile)
    p = os.fspath(path)
    if not p or "\0" in p:
        raise SourceError("empty path or a NUL byte in the path")
    if not p.startswith("/"):
        p = _join(os.getcwd(), p)
    fds: list[int] = []
    try:
        root_fd = _open("/", _DIR_FLAGS)
        fds.append(root_fd)
        # The folder chain of the walk: (path, fd, (dev, ino)).
        chain = [("/", root_fd, _ident(os.fstat(root_fd)))]
        touched: dict[tuple[int, int], str] = {}
        todo = [c for c in reversed(p.split("/")) if c not in ("", ".")]
        links = 0
        while todo:
            name = todo.pop()
            if name == "..":
                if len(chain) > 1:
                    chain.pop()
                continue
            here, dfd, _ = chain[-1]
            where = _join(here, name)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError as e:
                raise SourceError(f"{where}: {_why(e)}") from None
            if stat.S_ISLNK(st.st_mode):
                links += 1
                if links > MAX_LINKS:
                    raise SourceError(f"more than {MAX_LINKS} symlinks in the path")
                try:
                    target = os.readlink(name, dir_fd=dfd)
                except OSError as e:
                    raise SourceError(f"{where}: {_why(e)}") from None
                if not target:
                    raise SourceError(f"{where}: empty symlink")
                if target.startswith("/"):
                    del chain[1:]
                todo.extend(c for c in reversed(target.split("/")) if c not in ("", "."))
                continue
            if todo:  # a folder on the way
                if not stat.S_ISDIR(st.st_mode):
                    raise SourceError(f"{where}: not a folder")
                try:
                    fd = _open(name, _DIR_FLAGS, dir_fd=dfd)
                except OSError as e:
                    raise SourceError(f"{where}: {_why(e)}") from None
                fds.append(fd)
                fst = os.fstat(fd)
                if not stat.S_ISDIR(fst.st_mode) or _ident(fst) != _ident(st):
                    raise SourceError(f"{where}: changed while it was read")
                chain.append((where, fd, _ident(fst)))
                if _ident(fst) in roots:
                    touched.setdefault(_ident(fst), roots[_ident(fst)])
                continue
            return _read_file(name, where, st, chain, touched, roots)
        raise SourceError(f"{chain[-1][0]}: a folder")
    finally:
        for fd in fds:
            os.close(fd)


def _read_file(name, where, st, chain, touched, roots) -> Source:
    if _ident(st) in roots:  # the file is itself a rw (file) mount
        touched.setdefault(_ident(st), roots[_ident(st)])
    have = {ident for _, _, ident in chain} | {_ident(st)}
    for ident, host in touched.items():
        if ident not in have:
            raise SourceError(
                f"the path goes into the rw mount {host} but resolves to {where}, outside "
                "that mount. The agent in the box can write that mount, so agentbox does "
                "not follow a path out of it; name the file you mean directly"
            )
    if not stat.S_ISREG(st.st_mode):
        raise SourceError(f"{where}: {_kind(st.st_mode)}, not a regular file")
    dfd = chain[-1][1]
    try:
        fd = _open(name, _FILE_FLAGS, dir_fd=dfd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise SourceError(f"{where}: changed to a symlink while it was read") from None
        raise SourceError(f"{where}: {_why(e)}") from None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or _ident(fst) != _ident(st):
            raise SourceError(f"{where}: changed while it was read")
        if fst.st_size > SOURCE_MAX:
            raise SourceError(f"{where}: larger than {SOURCE_MAX} bytes")
        parts: list[bytes] = []
        size = 0
        while size <= SOURCE_MAX:
            chunk = os.read(fd, SOURCE_MAX + 1 - size)
            if not chunk:
                break
            parts.append(chunk)
            size += len(chunk)
        if size > SOURCE_MAX:
            raise SourceError(f"{where}: larger than {SOURCE_MAX} bytes")
    except OSError as e:
        raise SourceError(f"{where}: {_why(e)}") from None
    finally:
        os.close(fd)
    rw = next(iter(touched.values()), None)
    return Source(b"".join(parts), where, rw)
