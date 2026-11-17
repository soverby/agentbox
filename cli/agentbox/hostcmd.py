"""Program check for the host commands of config.toml (PLAN §2.7).

The host runs `fire_command` (the fire hook) and `report_command` with the
rights of the user. A box must not be able to change the code that they start.
`check` refuses a command when a path of it is in a `rw` mount of any profile:

- Paths: the program; each word of the program's `#!` line; each other word
  (and VALUE of `-x=VALUE` / `--name=VALUE`). An absolute word as it is, `~`
  and `~/` expanded, any other word relative to `/` (the working directory of
  the command). A path is checked also when it does not exist: a box can make
  a missing file in its mount.
- Mounts: each `[[mount]]` whose `mode` is not exactly "ro", in each profile
  file: each regular file in the profiles folder whose name ends in ".toml"
  without regard to case. Only the TOML is read, not the full schema, so a
  profile that fails another schema rule still counts.
- Rule: the lookup of each path is followed one name at a time, through each
  symlink. The command is refused when the final realpath, or a real folder
  that holds a name on the way, is the same as or inside the realpath of a
  `rw` mount: by device and inode, or by text (case-insensitive and NFD on
  macOS).
- Cannot check (refused, with the cause): an unreadable or non-TOML profile
  file, a profile entry that is not a regular file or is over PROFILE_CAP, a
  mount without a string `host`, a `~user` or relative `host`, more than
  MAX_LINKS symlinks or MAX_NAMES names in a lookup, a program that is not an
  absolute path, a profiles folder that cannot be listed.

Not covered: files that the program loads at run time from other places
(imports, PYTHONPATH, config, programs found on PATH), a path inside a word in
another form (`-I/path`, a shell string), hard links, and boxes that still run
with mounts from a profile file that changed since.
"""

from __future__ import annotations

import os
import stat
import sys
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from . import paths
from .profile import MountError, _expand_home

KEYS = ("fire_command", "report_command")
MAX_LINKS = 40  # symlinks followed in one lookup (Linux MAXSYMLINKS)
MAX_NAMES = 4096  # names in one lookup; a longer path cannot be opened (PATH_MAX)
SHEBANG_BYTES = 4096  # bytes of the program read for its `#!` line (kernels read 512+)
PROFILE_CAP = 1024 * 1024  # bytes of a profile file; larger: cannot check
REASON_CAP = 300  # characters of the one-line reason


@dataclass(frozen=True)
class RwMount:
    profile: str
    host: str  # as written in the profile
    real: str  # realpath of the expanded host path
    ident: tuple[int, int] | None = None  # (st_dev, st_ino) of `real`; None: does not exist


@dataclass(frozen=True)
class Mounts:
    rw: tuple[RwMount, ...]
    unknown: tuple[str, ...]  # why some mounts cannot be seen (each refuses)


class CannotCheck(Exception):
    pass


def _ident(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    return st.st_dev, st.st_ino


def profile_entries(pdir: Path) -> list[str]:
    """Names in `pdir` that end in ".toml" without regard to case: on a
    case-insensitive disk `box.load("x")` opens `x.TOML`. A name that starts
    with "." is left out: a profile name cannot start with "." (PLAN §2.7),
    so no box can load it, and editors and macOS make such files
    (`.#x.toml`, `._x.toml`). Sorted. Raises OSError when the folder cannot
    be listed."""
    return sorted(
        n for n in os.listdir(pdir) if n.casefold().endswith(".toml") and not n.startswith(".")
    )


def read_profile(path: Path) -> bytes:
    """The bytes of a profile file. Follows a symlink (as the loader does);
    never blocks on a FIFO or device; at most PROFILE_CAP bytes. Raises
    CannotCheck with the cause."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise CannotCheck("is not a regular file")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise CannotCheck(f"cannot be opened ({e.strerror or e})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CannotCheck("is not a regular file")
        chunks, size = [], 0
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
            size += len(chunk)
            if size > PROFILE_CAP:
                raise CannotCheck(f"is larger than {PROFILE_CAP // 1024 // 1024} MiB")
        return b"".join(chunks)
    except OSError as e:
        raise CannotCheck(f"cannot be read ({e.strerror or e})") from None
    finally:
        os.close(fd)


def rw_mounts(pdir: Path | None = None) -> Mounts:
    """Every mount whose mode is not exactly "ro", of every profile file in
    `pdir` (default: the profiles folder of the config home)."""
    pdir = paths.profiles_dir() if pdir is None else pdir
    try:
        entries = profile_entries(pdir)
    except FileNotFoundError:
        return Mounts((), ())
    except OSError as e:
        return Mounts((), (f"the profiles folder cannot be listed ({e.strerror or e})",))
    home = os.path.expanduser("~")
    rw: list[RwMount] = []
    unknown: list[str] = []
    for entry in entries:
        name = entry[: -len(".toml")]
        try:
            data = tomllib.loads(read_profile(pdir / entry).decode("utf-8"))
        except CannotCheck as e:
            unknown.append(f"profile file {entry} {e}")
            continue
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            unknown.append(f"profile {name} cannot be read as TOML")
            continue
        raw = data.get("mount", [])
        if not isinstance(raw, list):
            unknown.append(f"profile {name}: mount is not an array of tables")
            continue
        for i, m in enumerate(raw):
            if not isinstance(m, dict) or not isinstance(m.get("host"), str):
                unknown.append(f"profile {name}: mount[{i}] has no string host")
                continue
            if m.get("mode", "ro") == "ro":
                continue
            try:
                host = _expand_home(m["host"], home)
            except MountError:
                host = ""
            if not os.path.isabs(host):
                unknown.append(f"profile {name}: mount {m['host']} is not an absolute path")
                continue
            real = os.path.realpath(host)
            rw.append(RwMount(name, m["host"], real, _ident(real)))
    return Mounts(tuple(rw), tuple(unknown))


def lookup(path: str) -> tuple[list[str], str]:
    """Follow the lookup of absolute `path` one name at a time, through each
    symlink. (The real folders that hold a name on the way, the final real
    path.) A missing name is kept as written, as os.path.realpath does.
    Raises CannotCheck after MAX_LINKS symlinks, MAX_NAMES names, or an
    unreadable link."""
    todo = path.split("/")[::-1]  # a stack: the next name is last
    cur = "/"
    dirs: dict[str, None] = {}  # an ordered set: no quadratic search
    links = names = 0
    while todo:
        name = todo.pop()
        if name in ("", "."):
            continue
        names += 1
        if names > MAX_NAMES:
            raise CannotCheck(f"more than {MAX_NAMES} names in {path}")
        if name == "..":
            cur = os.path.dirname(cur)
            continue
        dirs[cur] = None
        nxt = os.path.join(cur, name)
        try:
            st = os.lstat(nxt)
        except OSError:
            cur = nxt  # missing (or not reachable): the rest is kept as written
            continue
        if not stat.S_ISLNK(st.st_mode):
            cur = nxt
            continue
        links += 1
        if links > MAX_LINKS:
            raise CannotCheck(f"more than {MAX_LINKS} symlinks in {path}")
        try:
            target = os.readlink(nxt)
        except OSError as e:
            raise CannotCheck(f"cannot read the symlink {nxt} ({e.strerror or e})") from None
        if target.startswith("/"):
            cur = "/"
        todo.extend(target.split("/")[::-1])
    return list(dirs), cur


def shebang_words(prog: str) -> list[str]:
    """The words of the program's `#!` line ([] when it has none or is not a
    regular file that can be read). No FIFO or device is opened."""
    try:
        if not stat.S_ISREG(os.stat(prog).st_mode):
            return []
        fd = os.open(prog, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        head = os.read(fd, SHEBANG_BYTES)
    except OSError:
        return []
    finally:
        os.close(fd)
    if not head.startswith(b"#!"):
        return []
    return head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").split()


def _as_path(word: str, home: str) -> str:
    if word == "~" or word.startswith("~/"):
        word = home + word[1:]
    return word if word.startswith("/") else "/" + word  # relative to the command's cwd "/"


def command_paths(argv) -> list[tuple[str, str]]:
    """(what, absolute path) for each path of the command (see the module text)."""
    home = os.path.expanduser("~")
    out = [("program", argv[0])]
    out += [("#! line", _as_path(w, home)) for w in shebang_words(argv[0])]
    for i, word in enumerate(argv[1:], 1):
        out.append((f"word {i}", _as_path(word, home)))
        if word.startswith("-") and "=" in word:
            out.append((f"word {i}", _as_path(word.split("=", 1)[1], home)))
    return out


def _norm(p: str, ci: bool) -> str:
    """ci (macOS): case folded and NFD-normalised, as APFS compares names."""
    p = p.rstrip("/") or "/"
    if not ci:
        return p
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", p).casefold())


def within(path: str, mount: str, ci: bool) -> bool:
    """`path` is the same as or inside `mount` (both real, absolute), by text."""
    p, m = _norm(path, ci), _norm(mount, ci)
    return p == m or p.startswith(m.rstrip("/") + "/")


def problems(argv, mounts: Mounts | None = None, ci: bool | None = None) -> list[str]:
    """Every reason to refuse the command (not cleaned, not cut); [] = allowed."""
    ci = sys.platform == "darwin" if ci is None else ci
    argv = list(argv or ())
    if not argv or not isinstance(argv[0], str) or not argv[0].startswith("/"):
        return ["cannot check: the program is not an absolute path"]
    mounts = rw_mounts() if mounts is None else mounts
    out: list[str] = []
    idents: dict[str, tuple[int, int] | None] = {}  # stat once per real path
    for what, path in command_paths(argv):
        try:
            dirs, real = lookup(path)
        except CannotCheck as e:
            out.append(f"cannot check: {e}")
            continue
        on_way = (real, *dirs)
        for x in on_way:
            if x not in idents:
                idents[x] = _ident(x)
        seen = {idents[x] for x in on_way} - {None}
        for m in mounts.rw:
            # by identity (two spellings of one folder), or by text (also a missing root)
            if m.ident in seen or any(within(x, m.real, ci) for x in on_way):
                out.append(f"rw mount of profile {m.profile} ({m.host}) holds {path} ({what})")
    out += [f"cannot check: {u}" for u in mounts.unknown]
    return list(dict.fromkeys(out))


def one_line(text: str, cap: int = REASON_CAP) -> str:
    """Control, format, and line/paragraph separator characters shown as
    \\xNN or \\uNNNN, then cut to `cap` characters."""
    s = "".join(
        (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
        if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
        else c
        for c in text
    )
    return s if len(s) <= cap else s[: cap - 1] + "…"


def check(argv, mounts: Mounts | None = None, ci: bool | None = None) -> str | None:
    """The program check (PLAN §2.7) for `fire_command` or `report_command`.
    None: allowed. Else the reason to refuse: one line, control characters
    shown as \\xNN, at most REASON_CAP characters. An error is a refusal; only
    a signal (an Exception with `signum`, schedule.Terminated) is raised."""
    try:
        found = problems(argv, mounts, ci)
    except Exception as e:  # noqa: BLE001 - a check that fails refuses
        if isinstance(getattr(e, "signum", None), int):
            raise  # a signal (schedule.Terminated) is not a check result
        found = [f"cannot check: {type(e).__name__}: {e}"]
    if not found:
        return None
    more = f" (and {len(found) - 1} more)" if len(found) > 1 else ""
    return one_line(found[0], REASON_CAP - len(more)) + more  # the count is never cut
