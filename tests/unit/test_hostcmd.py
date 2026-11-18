"""Program check for the fire hook and report_command (PLAN §2.7, §2.8, §4).

Temp homes only: AGENTBOX_CONFIG_HOME and HOME point into tmp_path.
"""

import os
import sys
from pathlib import Path

import pytest
from agentbox import doctor, hostcmd, paths


@pytest.fixture
def w(tmp_path, monkeypatch):
    """Config home with a profiles folder, a HOME, and a helper to write a
    profile. Returns a namespace-like dict of paths."""
    tmp = Path(os.path.realpath(tmp_path))
    monkeypatch.setenv("AGENTBOX_CONFIG_HOME", str(tmp / "cfg"))
    monkeypatch.setenv("HOME", str(tmp / "home"))
    (tmp / "cfg" / "profiles").mkdir(parents=True)
    (tmp / "home").mkdir()
    return tmp


def profile(w, name, *mounts, raw=None):
    """mounts: (host, mode) pairs; mode None = no mode key (default ro)."""
    if raw is None:
        raw = '[box]\nagents = ["claude"]\n'
        for host, mode in mounts:
            raw += f'\n[[mount]]\nhost = "{host}"\n' + (f'mode = "{mode}"\n' if mode else "")
    f = w / "cfg" / "profiles" / f"{name}.toml"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(raw)
    return f


def prog(path: Path, body="#!/bin/sh\nexit 0\n") -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)
    return str(path)


def chk(argv):
    return hostcmd.check(argv)


def allp(argv):
    """Every problem, uncut (tmp paths are long: the one-line reason is cut)."""
    return "\n".join(hostcmd.problems(argv))


# ---------------------------------------------------------------- the rule
def test_program_in_a_rw_mount_of_the_firing_profile(w):
    p = prog(w / "proj" / "bin" / "hook")
    profile(w, "odin", (str(w / "proj"), "rw"))
    assert hostcmd.problems([p]) == [f"rw mount of profile odin ({w / 'proj'}) holds {p} (program)"]
    assert chk([p]).startswith(f"rw mount of profile odin ({w / 'proj'}) holds ")


def test_program_in_a_rw_mount_of_another_profile(w):
    p = prog(w / "proj" / "hook")
    profile(w, "alpha", (str(w / "other"), "rw"))
    profile(w, "beta", (str(w / "proj"), "rw"))
    why = chk([p])
    assert why is not None and "of profile beta" in why and "alpha" not in why


def test_ro_mount_is_allowed(w):
    p = prog(w / "proj" / "hook")
    profile(w, "a", (str(w / "proj"), "ro"))
    profile(w, "b", (str(w / "proj"), None))  # no mode: ro (the schema default)
    assert chk([p]) is None


def test_mode_that_is_not_ro_counts_as_rw(w):
    p = prog(w / "proj" / "hook")
    profile(w, "a", (str(w / "proj"), "RW"))  # the schema refuses it; the check does not trust that
    assert "of profile a" in allp([p])


def test_mount_equal_to_the_program_file(w):
    p = prog(w / "hook")
    profile(w, "a", (p, "rw"))
    assert "of profile a" in allp([p])


def test_mount_that_is_a_parent_of_the_programs_folder(w):
    p = prog(w / "a" / "b" / "c" / "hook")
    profile(w, "x", (str(w / "a"), "rw"))
    assert "rw mount" in allp([p])


def test_mount_below_the_programs_folder_that_does_not_hold_it_is_allowed(w):
    p = prog(w / "repo" / "bin" / "hook")
    (w / "repo" / "data").mkdir()
    profile(w, "x", (str(w / "repo" / "data"), "rw"))
    assert chk([p]) is None


def test_nested_rw_mount_inside_a_ro_mount(w):
    ok = prog(w / "repo" / "bin" / "hook")
    bad = prog(w / "repo" / "data" / "hook")
    profile(w, "x", (str(w / "repo"), "ro"), (str(w / "repo" / "data"), "rw"))
    assert chk([ok]) is None
    assert f"rw mount of profile x ({w / 'repo' / 'data'})" in allp([bad])


def test_given_path_outside_but_realpath_in_the_mount(w):
    real = prog(w / "proj" / "hook")
    link = w / "bin" / "hook"
    link.parent.mkdir()
    link.symlink_to(real)
    profile(w, "x", (str(w / "proj"), "rw"))
    assert hostcmd.problems([str(link)]) == [
        f"rw mount of profile x ({w / 'proj'}) holds {link} (program)"
    ]


def test_symlink_inside_the_mount_that_points_out_of_it(w):
    """The realpath is outside, but the box can repoint the link."""
    real = prog(w / "safe" / "hook")
    (w / "proj").mkdir()
    (w / "proj" / "hook").symlink_to(real)
    profile(w, "x", (str(w / "proj"), "rw"))
    assert os.path.realpath(w / "proj" / "hook") == real
    assert "rw mount" in allp([str(w / "proj" / "hook")])


def test_symlinked_folder_in_the_mount_on_the_way(w):
    real = prog(w / "safe" / "bin" / "hook")
    (w / "proj").mkdir()
    (w / "proj" / "bin").symlink_to(w / "safe" / "bin")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert "rw mount" in allp([str(w / "proj" / "bin" / "hook")])
    assert chk([real]) is None  # the real path does not go through the mount


def test_mount_reached_through_a_symlink_counts_by_its_realpath(w):
    p = prog(w / "proj" / "hook")
    (w / "home" / "proj-link").symlink_to(w / "proj")
    profile(w, "x", ("~/proj-link", "rw"))
    assert "rw mount of profile x (~/proj-link) holds" in allp([p])


def test_relative_and_tilde_program_paths_cannot_be_checked(w):
    for argv in (["bin/hook"], ["~/hook"], [], [""]):
        assert chk(argv) == "cannot check: the program is not an absolute path"


def test_config_refuses_a_relative_or_tilde_program(w):
    for v in ("bin/hook", "~/hook"):
        (w / "cfg" / "config.toml").write_text(f'fire_command = "{v}"\n')
        with pytest.raises(paths.ConfigError, match="absolute path"):
            paths.load_config()


def test_program_that_does_not_exist(w):
    profile(w, "x", (str(w / "proj"), "rw"))
    (w / "proj").mkdir()
    assert chk([str(w / "nowhere" / "hook")]) is None  # outside: the run reports the error
    assert "rw mount" in allp([str(w / "proj" / "later")])  # inside: a box can make it


# ---------------------------------------------------------------- other words
def test_script_for_an_interpreter_outside(w):
    s = prog(w / "proj" / "hook.py", "print(1)\n")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert hostcmd.problems([sys.executable, s]) == [
        f"rw mount of profile x ({w / 'proj'}) holds {s} (word 1)"
    ]
    assert "(word 2)" in allp([sys.executable, "-u", s])


def test_option_value_and_tilde_words(w):
    (w / "home" / "proj").mkdir()
    profile(w, "x", ("~/proj", "rw"))
    py = sys.executable
    assert "(word 1)" in allp([py, f"--config={w / 'home' / 'proj' / 'c.toml'}"])
    assert "(word 2)" in allp([py, "--directory", "~/proj", "-m", "mod"])
    assert chk([py, "~"]) is None  # ~ is HOME: it holds the mount, it is not inside it
    rel = str(w / "home" / "proj" / "x.py").lstrip("/")  # relative to the command's cwd "/"
    assert "(word 1)" in allp([py, rel])


def test_words_that_are_not_paths_are_allowed(w):
    profile(w, "x", (str(w / "proj"), "rw"))
    (w / "proj").mkdir()
    assert chk([sys.executable, "-m", "json.tool", "--sort-keys", "a=b"]) is None


def test_shebang_interpreter_in_a_mount(w):
    interp = prog(w / "proj" / ".venv" / "bin" / "python")
    p = prog(w / "bin" / "hook", f"#!{interp} -u\nprint(1)\n")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert hostcmd.problems([p]) == [
        f"rw mount of profile x ({w / 'proj'}) holds {interp} (#! line)"
    ]


def test_shebang_is_not_read_from_a_fifo(w):
    fifo = w / "fifo"
    os.mkfifo(fifo)
    assert hostcmd.shebang_words(str(fifo)) == []  # returns at once: no open, no block


# ---------------------------------------------------------------- profiles that cannot be read
def test_unparsable_profile_refuses_with_its_name(w):
    p = prog(w / "bin" / "hook")
    profile(w, "good", (str(w / "proj"), "rw"))
    profile(w, "broken", raw="[[mount]\nhost = 'x'\n")
    assert chk([p]) == "cannot check: profile broken cannot be read as TOML"


@pytest.mark.parametrize(
    "raw,why",
    [
        ('mount = "x"\n', "mount is not an array of tables"),
        ("[[mount]]\nmode = 'rw'\n", "mount[0] has no string host"),
        ("[[mount]]\nhost = 3\n", "mount[0] has no string host"),
        ("[[mount]]\nhost = '~bob/x'\nmode = 'rw'\n", "mount ~bob/x is not an absolute path"),
        ("[[mount]]\nhost = 'rel/x'\nmode = 'rw'\n", "mount rel/x is not an absolute path"),
    ],
)
def test_mount_entries_that_cannot_be_checked(w, raw, why):
    p = prog(w / "bin" / "hook")
    profile(w, "odd", raw=raw)
    assert chk([p]) == f"cannot check: profile odd: {why}"


def test_profile_that_fails_another_schema_rule_still_counts(w):
    p = prog(w / "proj" / "hook")
    raw = f'[box]\nagents = ["nope"]\nbogus = 1\n\n[[mount]]\nhost = "{w / "proj"}"\nmode = "rw"\n'
    profile(w, "x", raw=raw)
    assert "of profile x" in allp([p])


def test_retired_and_backup_files_are_not_profiles(w):
    p = prog(w / "proj" / "hook")
    pdir = w / "cfg" / "profiles"
    (pdir / "retired").mkdir()
    rw = f'[[mount]]\nhost = "{w / "proj"}"\nmode = "rw"\n'
    (pdir / "retired" / "old.toml").write_text(rw)
    (pdir / "retired" / "broken.toml").write_text("[[[")
    (pdir / "news.toml.bak-20261029").write_text(rw)
    (pdir / "x.toml.bak").write_text("[[[")
    profile(w, "live", (str(w / "proj"), "ro"))
    assert chk([p]) is None


def test_dot_names_are_not_profiles(w):
    """An editor lock symlink or an AppleDouble file must not refuse the hook:
    a profile name cannot start with ".", so no box can load such a file."""
    p = prog(w / "proj" / "hook")
    pdir = w / "cfg" / "profiles"
    (pdir / ".#live.toml").symlink_to("user@host.123")  # Emacs lock: a broken symlink
    (pdir / "._live.toml").write_bytes(b"\x00\x05\x16\x07not toml")
    (pdir / ".hidden.toml").write_text(f'[[mount]]\nhost = "{w / "proj"}"\nmode = "rw"\n')
    profile(w, "live", (str(w / "proj"), "ro"))
    assert chk([p]) is None
    # the name rule this relies on: the loader refuses such a profile name
    from agentbox import profile as profmod

    with pytest.raises(profmod.ProfileError):
        profmod.parse_profile({}, ".hidden")


def test_no_profiles_folder_is_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTBOX_CONFIG_HOME", str(tmp_path / "none"))
    assert hostcmd.check(["/bin/sh"]) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root can list any folder")
def test_profiles_folder_that_cannot_be_listed(w):
    pdir = w / "cfg" / "profiles"
    pdir.chmod(0)
    try:
        assert chk(["/bin/sh"]).startswith("cannot check: the profiles folder cannot be listed")
    finally:
        pdir.chmod(0o700)


def test_symlink_loop_cannot_be_checked(w):
    (w / "a").symlink_to(w / "b")
    (w / "b").symlink_to(w / "a")
    import threading

    got = []
    t = threading.Thread(target=lambda: got.append(chk([str(w / "a")])), daemon=True)
    t.start()
    t.join(10)  # a lookup without a link limit never ends: fail, do not hang
    assert got == [f"cannot check: more than 40 symlinks in {w / 'a'}"]


# ---------------------------------------------------------------- reason text
def test_reason_is_one_line_escaped_and_bounded(w):
    evil = w / "pro\nj\x1b[2J\u2028x"
    p = prog(evil / "hook")
    profile(w, "x", (str(evil).replace("\n", "\\n").replace("\x1b", "\\u001b"), "rw"))
    why = chk([p])
    assert "\n" not in why and "\x1b" not in why and "\u2028" not in why
    assert "\\x0a" in why and "\\x1b" in why and "\\u2028" in why
    long = w / ("d" * 200) / ("e" * 200)
    p2 = prog(long / "hook")
    profile(w, "x", (str(long), "rw"))
    why = chk([p2])
    assert len(why) == hostcmd.REASON_CAP and why.endswith("…")
    assert why.startswith("rw mount of profile x (")  # the name comes before any cut


def test_more_than_one_problem_is_counted(w):
    p = prog(w / "proj" / "hook")
    profile(w, "a", (str(w / "proj"), "rw"))
    profile(w, "b", (str(w), "rw"))
    why = chk([p, str(w / "proj" / "x")])
    assert why.endswith(" (and 3 more)") and len(why) <= hostcmd.REASON_CAP
    assert why.startswith("rw mount of profile a (")
    assert len(hostcmd.problems([p, str(w / "proj" / "x")])) == 4


def test_the_count_is_never_cut(monkeypatch):
    monkeypatch.setattr(hostcmd, "problems", lambda *a, **k: ["x" * 500, "y", "z"])
    why = hostcmd.check(["/bin/sh"])
    assert len(why) == hostcmd.REASON_CAP and why.endswith("x… (and 2 more)")


def test_case_insensitive_compare():
    assert hostcmd.within("/Users/Me/Proj/hook", "/users/me/proj", ci=True)
    assert not hostcmd.within("/Users/Me/Proj/hook", "/users/me/proj", ci=False)
    assert not hostcmd.within("/a/projX/hook", "/a/proj", ci=False)  # not a prefix of a name
    assert hostcmd.within("/a/proj", "/a/proj", ci=False)
    assert hostcmd.within("/anything", "/", ci=False)


def test_an_error_in_the_check_refuses(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(hostcmd, "rw_mounts", boom)
    assert hostcmd.check(["/bin/sh"]) == "cannot check: RuntimeError: disk on fire"


def test_a_signal_in_the_check_is_raised(monkeypatch):
    from agentbox import schedule

    def term(*a, **k):
        raise schedule.Terminated(15)

    monkeypatch.setattr(hostcmd, "rw_mounts", term)
    with pytest.raises(schedule.Terminated):
        hostcmd.check(["/bin/sh"])


# ---------------------------------------------------------------- doctor 23 (PLAN §4)
def test_check_23_skip_pass_fail(w):
    cfg = w / "cfg" / "config.toml"
    cfg.write_text("")
    r = doctor.check_23()
    assert (r.status, r.check) == ("SKIP", "23-host-commands")
    assert r.detail == "no fire_command and no report_command set"
    hook = prog(w / "proj" / "hook")
    rep = prog(w / "bin" / "report")
    cfg.write_text(f'fire_command = "{hook}"\nreport_command = "{rep}"\n')
    r = doctor.check_23()
    assert r.status == "PASS"
    assert (
        r.detail
        == "fire_command is outside every rw mount; report_command is outside every rw mount"
    )
    profile(w, "odin", (str(w / "proj"), "rw"))
    r = doctor.check_23()
    assert r.status == "FAIL"
    assert r.detail.startswith(f"fire_command: rw mount of profile odin ({w / 'proj'}) holds ")
    profile(w, "broken", raw="[[[")
    r = doctor.check_23()
    assert r.status == "FAIL" and "report_command: cannot check: profile broken" in r.detail


def test_check_23_bad_config_is_a_fail(w):
    (w / "cfg" / "config.toml").write_text("bogus = 1\n")
    r = doctor.check_23()
    assert r.status == "FAIL" and "unknown key" in r.detail


def test_check_23_sorts_after_22():
    res = [doctor.Result("PASS", "23-host-commands"), doctor.Result("PASS", "22-report")]
    got = sorted(res, key=lambda x: (doctor._num(x.check), x.check))
    assert [x.check for x in got] == ["22-report", "23-host-commands"]


# ---------------------------------------------------------------- identity, listing, limits
darwin_only = pytest.mark.skipif(
    sys.platform != "darwin", reason="APFS: one folder has several spellings"
)
NFC, NFD = "café", "café"


@darwin_only
@pytest.mark.parametrize("mount_form,argv_form", [(NFC, NFD), (NFD, NFC)])
def test_nfc_and_nfd_spellings_of_one_folder_match_by_identity(w, mount_form, argv_form):
    (w / NFC).mkdir()
    prog(w / NFC / "hook")
    profile(w, "x", (str(w / mount_form), "rw"))
    argv = [str(w / argv_form / "hook")]
    for ci in (True, False):  # ci=False: the text compare cannot match; identity does
        assert "rw mount of profile x (" in "\n".join(hostcmd.problems(argv, ci=ci))
    assert chk(argv) is not None


@darwin_only
def test_case_spelling_matches_by_identity_without_the_text_compare(w):
    prog(w / "Proj" / "hook")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert hostcmd.problems([str(w / "PROJ" / "hook")], ci=False) != []


def test_missing_mount_root_is_compared_by_nfd_text(w):
    """No inode to compare: the text compare, NFD-normalised when ci."""
    profile(w, "x", (str(w / NFC), "rw"))  # does not exist
    argv = [str(w / NFD / "hook")]
    assert hostcmd.rw_mounts().rw[0].ident is None
    assert "rw mount of profile x (" in "\n".join(hostcmd.problems(argv, ci=True))
    assert hostcmd.problems(argv, ci=False) == []  # Linux: two different names


def test_case_insensitive_default_follows_the_platform(w, monkeypatch):
    profile(w, "x", (str(w / "Missing"), "rw"))  # missing root: only the text compare
    argv = [str(w / "missing" / "hook")]
    monkeypatch.setattr(sys, "platform", "darwin")
    assert hostcmd.problems(argv) != []
    monkeypatch.setattr(sys, "platform", "linux")
    assert hostcmd.problems(argv) == []


def test_profile_with_upper_case_suffix_counts(w):
    p = prog(w / "proj" / "hook")
    (w / "cfg" / "profiles" / "q.TOML").write_text(
        f'[[mount]]\nhost = "{w / "proj"}"\nmode = "rw"\n'
    )
    assert "rw mount of profile q (" in allp([p])


def test_symlinked_profile_file_is_followed_as_the_loader_does(w):
    p = prog(w / "proj" / "hook")
    real = w / "elsewhere.toml"
    real.write_text(f'[[mount]]\nhost = "{w / "proj"}"\nmode = "rw"\n')
    (w / "cfg" / "profiles" / "s.toml").symlink_to(real)
    assert "rw mount of profile s (" in allp([p])


@pytest.mark.parametrize("kind", ["fifo", "folder", "broken link"])
def test_profile_entry_that_is_not_a_regular_file_cannot_be_checked(w, kind):
    import threading

    f = w / "cfg" / "profiles" / "n.toml"
    if kind == "fifo":
        os.mkfifo(f)
    elif kind == "folder":
        f.mkdir()
    else:
        f.symlink_to(w / "gone.toml")
    got = []
    t = threading.Thread(target=lambda: got.append(chk(["/bin/sh"])), daemon=True)
    t.start()
    t.join(10)  # a FIFO must never block the check (and with it the fire)
    assert len(got) == 1 and got[0].startswith("cannot check: profile file n.toml ")


def test_profile_file_over_the_cap_cannot_be_checked(w):
    f = w / "cfg" / "profiles" / "big.toml"
    f.write_text("# " + "x" * hostcmd.PROFILE_CAP + "\n")
    assert chk(["/bin/sh"]) == "cannot check: profile file big.toml is larger than 1 MiB"


def test_shebang_line_longer_than_256_bytes(w):
    interp = prog(w / "proj" / "python")
    line = "#!/usr/bin/env " + "-S " * 95 + interp  # about 300 bytes, last word in the mount
    assert 280 < len(line) < 4096
    p = prog(w / "bin" / "hook", line + "\nprint(1)\n")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert f"holds {interp} (#! line)" in allp([p])


def test_long_word_is_bounded_and_fast(w):
    import threading
    import time

    profile(w, "x", (str(w / "proj"), "rw"))
    word = "/" + "a/" * 200_000
    got = []
    t0 = time.monotonic()
    t = threading.Thread(target=lambda: got.append(chk(["/bin/sh", word])), daemon=True)
    t.start()
    t.join(10)
    assert got and got[0].startswith(f"cannot check: more than {hostcmd.MAX_NAMES} names in /a/a/")
    assert time.monotonic() - t0 < 5
    ok = "/" + "a/" * (hostcmd.MAX_NAMES - 10)  # under the bound: checked, quickly
    t0 = time.monotonic()
    assert chk(["/bin/sh", ok]) is None and time.monotonic() - t0 < 5


def test_dotdot_is_followed(w):
    prog(w / "proj" / "hook")
    prog(w / "safe" / "hook")
    profile(w, "x", (str(w / "proj"), "rw"))
    assert "rw mount" in allp([str(w / "safe" / ".." / "proj" / "hook")])
    assert hostcmd.problems([str(w / "proj" / ".." / "safe" / "hook")]) == []


def test_relative_symlink_target_is_relative_to_the_link(w):
    prog(w / "proj" / "hook")
    (w / "bin").mkdir()
    (w / "bin" / "hook").symlink_to("../proj/hook")  # relative target
    profile(w, "x", (str(w / "proj"), "rw"))
    assert "rw mount of profile x (" in allp([str(w / "bin" / "hook")])


@pytest.mark.parametrize("mode", ["RO", "ro ", " ro", "Ro"])
def test_mode_that_only_looks_like_ro_counts_as_writable(w, mode):
    p = prog(w / "proj" / "hook")
    profile(w, "x", (str(w / "proj"), mode))
    assert "rw mount of profile x (" in allp([p])


def test_profile_fifo_is_never_opened_and_a_swap_after_stat_does_not_block(w, monkeypatch):
    """Three layers: stat before open (a FIFO is never opened), a non-blocking
    open, and fstat after open (an entry swapped for a FIFO after the stat)."""
    import threading

    fifo = w / "cfg" / "profiles" / "f.toml"
    os.mkfifo(fifo)
    real_open, real_stat = os.open, os.stat
    opened = []
    monkeypatch.setattr(
        os, "open", lambda p, fl, *a, **k: opened.append(p) or real_open(p, fl, *a, **k)
    )
    with pytest.raises(hostcmd.CannotCheck, match="is not a regular file"):
        hostcmd.read_profile(fifo)
    assert opened == []  # layer 1: never opened
    regular = real_stat(prog(w / "plain.toml", ""))  # stat says "regular": a swap after it
    monkeypatch.setattr(
        os, "stat", lambda p, *a, **k: regular if str(p) == str(fifo) else real_stat(p, *a, **k)
    )
    got = []

    def run():
        try:
            hostcmd.read_profile(fifo)
            got.append("read")
        except hostcmd.CannotCheck as e:
            got.append(str(e))

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(10)  # layer 2: the open does not block; layer 3: fstat refuses
    assert got == ["is not a regular file"] and opened == [fifo]


def test_missing_mount_root_under_a_symlinked_folder_is_compared_by_realpath(w):
    """No inode to compare, so the text compare needs the realpath of the root."""
    (w / "real").mkdir()
    (w / "home" / "link").symlink_to(w / "real")
    profile(w, "x", ("~/link/later", "rw"))  # `later` does not exist yet
    assert hostcmd.rw_mounts().rw[0].ident is None
    assert "rw mount of profile x (~/link/later)" in allp([str(w / "real" / "later" / "hook")])
