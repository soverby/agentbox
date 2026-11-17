"""Program check for the host commands of config.toml (PLAN §2.7).

The host runs `fire_command` (the fire hook) and `report_command` with the
rights of the user. A box must not be able to change the code that they start.
`check` refuses a command when a path of it is in a `rw` mount of any profile:

- Paths: the program; each word of the program's `#!` line; each other word
  (and VALUE of `-x=VALUE` / `--name=VALUE`). An absolute word as it is, `~`
  and `~/` expanded, any other word relative to `/` (the working directory of
  the command). A path is checked also when it does not exist: a box can make
  a missing file in its mount.
- Mounts: each `[[mount]]` whose `mode` is not "ro", in each profile file that
  the CLI lists (`launch.list_profiles`). Only the TOML is read, not the full
  schema, so a profile that fails another schema rule still counts.
- Rule: the lookup of each path is followed one name at a time, through each
  symlink. The command is refused when the final realpath, or a real folder
  that holds a name on the way, is the same as or inside the realpath of a
  `rw` mount (case-insensitive on macOS).
- Cannot check (refused, with the cause): an unreadable or non-TOML profile
  file, a mount without a string `host`, a `~user` or relative `host`, more
  than MAX_LINKS symlinks, a program that is not an absolute path, a profiles
  folder that cannot be listed.

Not covered: files that the program loads at run time from other places
(imports, PYTHONPATH, config, programs found on PATH), hard links, and boxes
that still run with mounts from a profile file that changed since.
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
from .launch import list_profiles
from .profile import MountError, _expand_home

KEYS = ("fire_command", "report_command")
MAX_LINKS = 40  # symlinks followed in one lookup (Linux MAXSYMLINKS)
SHEBANG_BYTES = 256  # bytes of the program read for its `#!` line
REASON_CAP = 300  # characters of the one-line reason


@dataclass(frozen=True)
class RwMount:
    profile: str
    host: str  # as written in the profile
    real: str  # realpath of the expanded host path


@dataclass(frozen=True)
class Mounts:
    rw: tuple[RwMount, ...]
    unknown: tuple[str, ...]  # why some mounts cannot be seen (each refuses)


class CannotCheck(Exception):
    pass


def rw_mounts(pdir: Path | None = None) -> Mounts:
    """Every mount whose mode is not "ro", of every profile file in `pdir`
    (default: the profiles folder of the config home)."""
    pdir = paths.profiles_dir() if pdir is None else pdir
    try:
        os.listdir(pdir)
    except FileNotFoundError:
        return Mounts((), ())
    except OSError as e:
        return Mounts((), (f"the profiles folder cannot be listed ({e.strerror or e})",))
    home = os.path.expanduser("~")
    rw: list[RwMount] = []
    unknown: list[str] = []
    for name in list_profiles(pdir):
        try:
            data = tomllib.loads((pdir / f"{name}.toml").read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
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
            rw.append(RwMount(name, m["host"], os.path.realpath(host)))
    return Mounts(tuple(rw), tuple(unknown))


def lookup(path: str) -> tuple[list[str], str]:
    """Follow the lookup of absolute `path` one name at a time, through each
    symlink. (The real folders that hold a name on the way, the final real
    path.) A missing name is kept as written, as os.path.realpath does.
    Raises CannotCheck after MAX_LINKS symlinks or an unreadable link."""
    todo = path.split("/")[::-1]  # a stack: the next name is last
    cur = "/"
    dirs: list[str] = []
    links = 0
    while todo:
        name = todo.pop()
        if name in ("", "."):
            continue
        if name == "..":
            cur = os.path.dirname(cur)
            continue
        if cur not in dirs:
            dirs.append(cur)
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
    return dirs, cur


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
    p = p.rstrip("/") or "/"
    return p.casefold() if ci else p


def within(path: str, mount: str, ci: bool) -> bool:
    """`path` is the same as or inside `mount` (both real, absolute)."""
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
    for what, path in command_paths(argv):
        try:
            dirs, real = lookup(path)
        except CannotCheck as e:
            out.append(f"cannot check: {e}")
            continue
        for m in mounts.rw:
            if any(within(x, m.real, ci) for x in (real, *dirs)):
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
