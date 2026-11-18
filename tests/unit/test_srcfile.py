"""The prompt and command file reader (PLAN §2.3, "Prompt and command files").

tests/unit/test_review_prompt_files.py holds the attack forms through the three
commands. This file adds: the check-then-open guarantee (a deterministic swap
between a check and the open that follows it, through `srcfile._open`),
non-regular files other than a FIFO, an unreadable file, files outside every
mount (also through the user's own symlinks), the warning, and fires.
"""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_review_prompt_files as p7
from agentbox import cli, schedule, srcfile
from agentbox.profile import Mount

CANARY, BENIGN = p7.CANARY, p7.BENIGN
world = p7.world  # the fixture: temp homes, profile p1 (rw mount + ro mount)


def prof(*mounts: tuple[Path, str]):
    return SimpleNamespace(
        mounts=[Mount(str(h), f"/m{i}", mode, False, str(h)) for i, (h, mode) in enumerate(mounts)]
    )


@pytest.fixture
def tree(tmp_path):
    """rw mount `mnt`, ro mount `ro`, and `outside` (in no mount)."""
    t = SimpleNamespace(mnt=tmp_path / "mnt", ro=tmp_path / "ro", out=tmp_path / "outside")
    for d in (t.mnt, t.ro, t.out):
        d.mkdir()
    (t.out / "canary.txt").write_bytes(CANARY)
    t.prof = prof((t.mnt, "rw"), (t.ro, "ro"))
    return t


def refused(path, profile, *words: str) -> str:
    with pytest.raises(srcfile.SourceError) as ei:
        srcfile.read(path, profile)
    msg = str(ei.value)
    for w in words:
        assert w in msg, msg
    return msg


# ---------------------------------------------------------------- check then open
def hook(monkeypatch, when, act, results: list | None = None):
    """Run `act()` once, just before the open of `when` (a name) by the reader.
    `results` gets "ok" or the OSError of that open."""
    real, done = os.open, []

    def fake(path, flags, *a, **kw):
        first = not done and os.path.basename(str(path)) == when
        if first:
            done.append(1)
            act()
        try:
            fd = real(path, flags, *a, **kw)
        except OSError as e:
            if first and results is not None:
                results.append(e)
            raise
        if first and results is not None:
            results.append("ok")
        return fd

    monkeypatch.setattr(srcfile, "_open", fake)
    return done


def test_file_swapped_for_symlink_after_check_is_refused(tree, monkeypatch):
    """lstat saw a regular file in the mount; the agent swaps it for a symlink to
    a host file before the open: O_NOFOLLOW makes the open fail."""
    f = tree.mnt / "p.md"
    f.write_bytes(BENIGN)

    def swap():
        f.unlink()
        f.symlink_to(tree.out / "canary.txt")

    done = hook(monkeypatch, "p.md", swap)
    refused(f, tree.prof, "changed to a symlink")
    assert done == [1]


def test_file_swapped_for_other_file_after_check_is_refused(tree, monkeypatch):
    """A different regular file at the same name: the inode differs from the one
    that was checked, so the reader refuses it."""
    f = tree.mnt / "p.md"
    f.write_bytes(BENIGN)
    other = tree.mnt / "other.md"
    other.write_bytes(b"other\n")
    done = hook(monkeypatch, "p.md", lambda: other.replace(f))
    refused(f, tree.prof, "changed while it was read")
    assert done == [1]


def test_file_swapped_for_fifo_after_check_does_not_block(tree, monkeypatch):
    """lstat saw a regular file; the agent swaps it for a FIFO before the open.
    O_NONBLOCK keeps the open from blocking; the inode check refuses it."""
    f = tree.mnt / "p.md"
    f.write_bytes(BENIGN)

    def swap():
        f.unlink()
        os.mkfifo(f)

    done = hook(monkeypatch, "p.md", swap)
    blocked, _, exc = p7.bounded(lambda: srcfile.read(f, tree.prof), fifo=f)
    assert done == [1] and not blocked
    assert isinstance(exc, srcfile.SourceError) and "changed while it was read" in str(exc)


def test_parent_swapped_after_walk_keeps_checked_folder(tree, monkeypatch):
    """The walk holds the folder `sub` open. The agent then moves it away and
    puts a symlink to `outside` at its name: the open is relative to the held
    folder, so the reader reads the checked file, never the canary."""
    sub = tree.mnt / "sub"
    sub.mkdir()
    (sub / "canary.txt").write_bytes(BENIGN)

    def swap():
        sub.rename(tree.mnt / "sub.old")
        sub.symlink_to(tree.out, target_is_directory=True)

    done = hook(monkeypatch, "canary.txt", swap)
    src = srcfile.read(sub / "canary.txt", tree.prof)
    assert done == [1]
    assert src.data == BENIGN and CANARY not in src.data


def test_parent_swapped_between_lstat_and_open_is_refused(tree, monkeypatch):
    """lstat saw the folder `sub`; the agent swaps it for a symlink before the
    folder open: O_NOFOLLOW | O_DIRECTORY fails, a clean refusal."""
    sub = tree.mnt / "sub"
    sub.mkdir()
    (sub / "canary.txt").write_bytes(BENIGN)

    def swap():
        sub.rename(tree.mnt / "sub.old")
        sub.symlink_to(tree.out, target_is_directory=True)

    results: list = []
    done = hook(monkeypatch, "sub", swap, results)
    refused(sub / "canary.txt", tree.prof)
    assert done == [1]
    # The kernel refused the folder open (O_NOFOLLOW), not the later inode check.
    assert len(results) == 1 and isinstance(results[0], OSError), results


def test_parent_swapped_for_other_folder_is_refused(tree, monkeypatch):
    """lstat saw the folder `sub`; the agent puts another real folder at that
    name before the open (no symlink, so O_NOFOLLOW passes). The folder inode
    differs from the one that was checked: refused, the other file is not read."""
    sub = tree.mnt / "sub"
    sub.mkdir()
    (sub / "p.md").write_bytes(BENIGN)
    other = tree.mnt / "other"
    other.mkdir()
    (other / "p.md").write_bytes(b"other folder\n")

    def swap():
        sub.rename(tree.mnt / "sub.old")
        other.rename(sub)

    results: list = []
    done = hook(monkeypatch, "sub", swap, results)
    refused(sub / "p.md", tree.prof, "changed while it was read")
    assert done == [1] and results == ["ok"]


def test_size_precheck_refuses_before_any_read(tree, monkeypatch):
    """fstat shows more than SOURCE_MAX bytes: refused with no read at all."""
    f = tree.mnt / "big.md"
    f.write_bytes(b"x" * (schedule.SOURCE_MAX + 1))
    calls: list = []
    real = os.read
    monkeypatch.setattr(srcfile, "_read", lambda fd, n: calls.append(n) or real(fd, n))
    refused(f, tree.prof, "larger than")
    assert calls == []
    (tree.mnt / "small.md").write_bytes(BENIGN)
    assert srcfile.read(tree.mnt / "small.md", tree.prof).data == BENIGN and calls  # hook live


def link_chain(d: Path, n: int, target: Path) -> Path:
    """n symlinks l0 -> l1 -> ... -> l{n-1} -> target; returns l0."""
    for i in range(n - 1, -1, -1):
        (d / f"l{i}").symlink_to(target if i == n - 1 else d / f"l{i + 1}")
    return d / "l0"


def test_symlink_limit_is_max_links(tree):
    real = tree.out / "real.md"
    real.write_bytes(BENIGN)
    ok, bad = tree.out / "ok", tree.out / "bad"
    ok.mkdir()
    bad.mkdir()
    assert srcfile.MAX_LINKS == 40
    assert srcfile.read(link_chain(ok, 40, real), tree.prof).data == BENIGN
    refused(link_chain(bad, 41, real), tree.prof, "more than 40 symlinks")


def test_run_swap_after_check_sends_nothing(world, monkeypatch):
    """End to end: the swap in `agentbox run` gives exit 1 and no stdin."""
    f = world["mount"] / "p.md"
    f.write_bytes(BENIGN)

    def swap():
        f.unlink()
        f.symlink_to(world["outside"] / "canary.txt")

    hook(monkeypatch, "p.md", swap)
    assert cli.main(["run", "p1", "--agent", "claude", "--prompt-file", str(f)]) == 1
    assert world["seen"]["stdin"] == []


# ---------------------------------------------------------------- file kinds
def test_directory_is_refused(tree):
    d = tree.mnt / "d"
    d.mkdir()
    refused(d, tree.prof, "a folder")
    refused(tree.out, tree.prof, "a folder")
    refused(str(tree.mnt / "d") + "/..", tree.prof, "a folder")


def test_device_is_refused_outside_mounts():
    """The user's own path to a device: refused before any open."""
    refused("/dev/null", prof(), "a character device, not a regular file")


def test_symlink_in_mount_to_device_is_refused(tree):
    (tree.mnt / "p.md").symlink_to("/dev/zero")
    refused(tree.mnt / "p.md", tree.prof, "outside that mount")


def test_fifo_outside_mounts_is_refused_without_blocking(tree):
    f = tree.out / "fifo"
    os.mkfifo(f)
    blocked, _, exc = p7.bounded(lambda: srcfile.read(f, tree.prof), fifo=f)
    assert not blocked
    assert isinstance(exc, srcfile.SourceError) and "a FIFO" in str(exc)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode 000 file")
def test_unreadable_file_is_refused(tree):
    f = tree.out / "secret.md"
    f.write_bytes(BENIGN)
    f.chmod(0)
    try:
        refused(f, tree.prof, "ermission denied")
    finally:
        f.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_size_cap_edges(tree):
    f = tree.mnt / "big.md"
    f.write_bytes(b"x" * schedule.SOURCE_MAX)
    assert len(srcfile.read(f, tree.prof).data) == schedule.SOURCE_MAX
    f.write_bytes(b"x" * (schedule.SOURCE_MAX + 1))
    refused(f, tree.prof, f"larger than {schedule.SOURCE_MAX} bytes")


def test_bad_paths_are_clean_refusals(tree):
    refused(tree.mnt / "missing.md", tree.prof, "No such file")
    refused("", tree.prof, "empty path")
    refused(str(tree.mnt) + "/a\0b", tree.prof, "NUL")
    (tree.out / "loop").symlink_to("loop")
    refused(tree.out / "loop", tree.prof, "symlinks in the path")
    (tree.out / "f").write_bytes(BENIGN)
    refused(str(tree.out / "f") + "/x", tree.prof, "not a folder")


# ---------------------------------------------------------------- outside every mount
def test_users_own_symlink_outside_mounts_works(tree):
    """A file in no mount, named through the user's own symlinks (a final
    symlink, a relative one, a symlinked parent folder): read, no warning."""
    real = tree.out / "real.md"
    real.write_bytes(BENIGN)
    home = tree.out.parent / "home"
    home.mkdir()
    (home / "abs.md").symlink_to(real)
    (home / "rel.md").symlink_to(os.path.relpath(real, home))
    (home / "dir").symlink_to(tree.out, target_is_directory=True)
    for p in (home / "abs.md", home / "rel.md", home / "dir" / "real.md"):
        src = srcfile.read(p, tree.prof)
        assert (src.data, src.path, src.rw_mount) == (BENIGN, str(real), None)


def test_ro_mount_file_works_without_warning(tree):
    f = tree.ro / "p.md"
    f.write_bytes(BENIGN)
    src = srcfile.read(f, tree.prof)
    assert (src.data, src.rw_mount) == (BENIGN, None)


def test_relative_path_starts_at_cwd(tree, monkeypatch):
    (tree.out / "p.md").write_bytes(BENIGN)
    monkeypatch.chdir(tree.out)
    assert srcfile.read("p.md", tree.prof).path == str(tree.out / "p.md")


def test_no_mounts_at_all(tree):
    (tree.out / "p.md").write_bytes(BENIGN)
    assert srcfile.read(tree.out / "p.md", prof()).data == BENIGN


# ---------------------------------------------------------------- inside a rw mount
def test_symlink_inside_same_mount_works_with_mount_named(tree):
    (tree.mnt / "a").mkdir()
    (tree.mnt / "a" / "real.md").write_bytes(BENIGN)
    (tree.mnt / "p.md").symlink_to("a/real.md")
    src = srcfile.read(tree.mnt / "p.md", tree.prof)
    assert (src.data, src.path, src.rw_mount) == (
        BENIGN,
        str(tree.mnt / "a/real.md"),
        str(tree.mnt),
    )


def test_dotdot_out_of_mount_is_refused(tree):
    (tree.mnt.parent / "beside.md").write_bytes(BENIGN)
    refused(str(tree.mnt) + "/../beside.md", tree.prof, "outside that mount")


def test_user_symlink_into_mount_then_out_is_refused(tree):
    """The user's own symlink leads into the rw mount; a symlink the agent
    planted there leads out again: refused (the walk touched the mount)."""
    (tree.mnt / "sub").symlink_to(tree.out, target_is_directory=True)
    link = tree.out.parent / "shortcut"
    link.symlink_to(tree.mnt, target_is_directory=True)
    refused(link / "sub" / "canary.txt", tree.prof, "outside that mount")


def test_mount_named_through_user_symlink_is_still_a_mount(tree):
    """The rw mount reached through the user's own symlink: same rule, warning."""
    (tree.mnt / "p.md").write_bytes(BENIGN)
    link = tree.out.parent / "shortcut"
    link.symlink_to(tree.mnt, target_is_directory=True)
    assert srcfile.read(link / "p.md", tree.prof).rw_mount == str(tree.mnt)


def test_symlink_into_ro_mount_is_refused(tree):
    (tree.ro / "canary.txt").write_bytes(CANARY)
    (tree.mnt / "p.md").symlink_to(tree.ro / "canary.txt")
    refused(tree.mnt / "p.md", tree.prof, "outside that mount")
    assert srcfile.read(tree.ro / "canary.txt", tree.prof).data == CANARY  # named directly


def test_missing_rw_mount_root_is_an_error(tree):
    p = prof((tree.mnt / "gone", "rw"))
    (tree.out / "p.md").write_bytes(BENIGN)
    refused(tree.out / "p.md", p, "cannot check the rw mount")


# ---------------------------------------------------------------- CLI: warning, record, fires
def test_run_warns_and_records_resolved_path(world, capsys):
    f = world["mount"] / "p.md"
    f.write_bytes(BENIGN)
    assert cli.main(["run", "p1", "--agent", "claude", "--prompt-file", str(f)]) == 0
    err = capsys.readouterr().err
    assert "warning: the prompt file" in err and "the agent in the box can change" in err
    assert world["seen"]["stdin"] == [BENIGN]


def test_run_outside_mounts_no_warning(world, capsys):
    f = world["outside"] / "p.md"
    f.write_bytes(BENIGN)
    assert cli.main(["run", "p1", "--cmd-file", str(f)]) == 0
    assert "warning" not in capsys.readouterr().err
    assert world["seen"]["stdin"] == [BENIGN]


def test_schedule_add_warns_for_rw_source(world, capsys):
    f = world["mount"] / "p.md"
    f.write_bytes(BENIGN)
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", "--cmd-file", str(f)]
    assert cli.main(add) == 0
    assert "warning: the command file" in capsys.readouterr().err
    assert schedule.load_job("p1", "j")["source"] == str(f)


def test_schedule_edit_needs_the_profile(world, capsys):
    f = world["mount"] / "p.md"
    f.write_bytes(BENIGN)
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", "--cmd-file", str(f)]
    assert cli.main(add) == 0
    (world["tmp"] / "cfg" / "profiles" / "p1.toml").unlink()
    capsys.readouterr()
    assert cli.main(["schedule", "edit", "p1", "j", "--cmd-file", str(f)]) == 1
    assert "no profile 'p1'" in capsys.readouterr().err
    assert cli.main(["schedule", "edit", "p1", "j", "--timeout", "5m"]) == 0  # no file: no profile


def test_fire_sends_job_copy_not_changed_source(world):
    """A fire reads the job copy: a source later swapped for a symlink to a host
    file does not change what the fire sends."""
    f = world["mount"] / "p.md"
    f.write_bytes(BENIGN)
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h",
           "--agent", "claude", "--prompt-file", str(f)]  # fmt: skip
    assert cli.main(add) == 0
    f.unlink()
    f.symlink_to(world["outside"] / "canary.txt")
    copy = schedule.job_dir("p1", "j") / schedule.job_file("agent")
    rc, _ = cli.sched_runner("p1", "claude", str(copy), None, 60)
    assert rc == 0 and world["seen"]["stdin"] == [BENIGN]


def test_fire_refuses_oversize_job_copy(world):
    """A job copy over the cap (only an old add could store one) fails the fire
    with the reader's message; nothing is sent."""
    jd = schedule.job_dir("p1", "j")
    jd.mkdir(parents=True)
    copy = jd / schedule.job_file("cmd")
    copy.write_bytes(b"x" * (schedule.SOURCE_MAX + 1))
    with pytest.raises(cli.RunFailed, match="larger than"):
        cli.sched_runner("p1", None, str(copy), None, 60)
    assert world["seen"]["stdin"] == []


# ---------------------------------------------------------------- one-line messages
FORGED = "nope\nagentbox: run ok, exit 0"


def one_line(err: str) -> None:
    assert err.endswith("\n") and err.count("\n") == 1, repr(err)
    assert "\r" not in err and "\x1b" not in err, repr(err)
    assert "\\x0a" in err or "\\x0d" in err or "\\x1b" in err, repr(err)


def test_forged_line_in_symlink_target_run(world, capsys):
    """The reviewer's case: a symlink in the rw mount whose target holds a
    newline and a fake agentbox line. The refusal is one line."""
    p = world["mount"] / "p.md"
    p.symlink_to(FORGED)
    assert cli.main(["run", "p1", "--agent", "claude", "--prompt-file", str(p)]) == 1
    one_line(capsys.readouterr().err)
    assert world["seen"]["stdin"] == []


def test_forged_line_in_symlink_target_schedule_add(world, capsys):
    p = world["mount"] / "job.sh"
    p.symlink_to(FORGED)
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", "--cmd-file", str(p)]
    assert cli.main(add) == 1
    one_line(capsys.readouterr().err)
    assert not schedule.job_dir("p1", "j").exists()


@pytest.mark.parametrize("bad", ["a\rb", "a\x1b[2Jb", "a\tb", "a\u2028b", "a\u202eb"])
def test_control_chars_in_names_are_shown_escaped(tree, bad):
    """CR, an escape sequence, tab, a line separator, a bidi override: in a
    symlink target (missing file) and in a real file name (refused: a control
    character in the path; format characters are only escaped)."""
    (tree.mnt / "p.md").symlink_to(bad)
    msg = refused(tree.mnt / "p.md", tree.prof)
    assert bad not in msg and msg == srcfile.show(msg) and "\n" not in msg
    real = tree.mnt / bad
    real.write_bytes(BENIGN)
    if "\u202e" in bad:  # not a control character: read, and shown escaped
        assert srcfile.read(tree.mnt / "p.md", tree.prof).data == BENIGN
        assert "\\u202e" in srcfile.show(str(real))
    else:
        msg = refused(tree.mnt / "p.md", tree.prof, "a control character in the path")
        assert bad not in msg


def test_show_is_bounded_and_single_line():
    s = srcfile.show("x" * 5000 + "\n" + "y" * 5000)
    assert len(s) <= srcfile.SHOW_MAX and "\n" not in s and s.startswith("x") and s.endswith("y")
    assert srcfile.show("plain/path.md") == "plain/path.md"
    assert srcfile.show("\udcff") == "\\udcff"  # a lone surrogate (undecodable byte)


# ---------------------------------------------------------------- trailing slash
def test_trailing_slash_on_a_file_is_refused(tree):
    f = tree.out / "file.md"
    f.write_bytes(BENIGN)
    refused(str(f) + "/", tree.prof, "not a folder")
    refused(str(f) + "/.", tree.prof, "not a folder")
    (tree.out / "ln").symlink_to("file.md/")
    refused(tree.out / "ln", tree.prof, "not a folder")
    assert srcfile.read(str(tree.out) + "//file.md", tree.prof).data == BENIGN


def test_trailing_slash_through_the_cli_is_refused(world, capsys):
    f = world["outside"] / "file.md"
    f.write_bytes(BENIGN)
    assert cli.main(["run", "p1", "--cmd-file", str(f) + "/"]) == 1
    assert "not a folder" in capsys.readouterr().err
    add = ["schedule", "add", "p1", "--name", "j", "--every", "1h", "--cmd-file", str(f) + "/"]
    assert cli.main(add) == 1
    assert world["seen"]["stdin"] == []
