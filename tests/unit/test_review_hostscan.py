"""Probe P9a (finding F3, ticket containerized-015): silent misses of the
host-config scan (`hostscan.snapshot` + `hostscan.diff`).

The agent can write any file in a `rw` mount. A later host `git` in that
directory runs what the agent planted. Each test makes one change that real
git reads (ground truth for the parser cases: `tests/isolation/git_config_probe.py`)
and asserts the SAFE behaviour: the diff reports a change, or the scan is
marked incomplete. A test that fails today carries a strict xfail marker:
remove it when the fix lands. Every command value is a path that does not
exist (`/x`), and no test runs git.
"""

from types import SimpleNamespace

import pytest
from agentbox import hostscan as hs

GAP = "containerized-015: "


def repo(tmp_path, config="[core]\n\tbare = false\n"):
    r = tmp_path / "m"
    (r / ".git" / "hooks").mkdir(parents=True)
    (r / ".git" / "hooks" / "pre-commit.sample").write_text("x")
    (r / ".git" / "config").write_text(config)
    return r


def prof(r):
    return SimpleNamespace(mounts=[SimpleNamespace(mode="rw", host_real=str(r))])


def append(f, text):
    with f.open("a") as fh:
        fh.write(text)


def reported(before, p) -> bool:
    after = hs.snapshot(p)
    return bool(hs.diff(before, after)) or after["incomplete"]


# ---------------------------------------------------------------- comment continuation
COMMENT_BS = "[core]\n\t# a note \\\n\tfsmonitor = /x\n"
VALUE_COMMENT_BS = "[core]\n\tx = y ; c \\\n\tfsmonitor = /x\n"


@pytest.mark.xfail(strict=True, reason=GAP + "a comment line ending in \\ hides the next line")
@pytest.mark.parametrize("text", [COMMENT_BS, VALUE_COMMENT_BS], ids=["comment", "value_comment"])
def test_parser_sees_key_after_comment_backslash(text):
    """git ends a comment at the newline; a backslash in a comment is text."""
    assert ("core.fsmonitor", "/x") in hs.parse_git_config(text)


@pytest.mark.xfail(strict=True, reason=GAP + "a comment line ending in \\ hides the next line")
@pytest.mark.parametrize("text", [COMMENT_BS, VALUE_COMMENT_BS], ids=["comment", "value_comment"])
def test_key_after_comment_backslash_reported(tmp_path, text):
    r = repo(tmp_path)
    before = hs.snapshot(prof(r))
    append(r / ".git" / "config", text)
    assert reported(before, prof(r))


def test_backslash_continuation_of_a_value_still_parsed():
    """Control: a backslash at the end of a VALUE (not a comment) continues
    it, for git and for hostscan."""
    assert ("core.fsmonitor", "/xy") in hs.parse_git_config("[core]\n\tfsmonitor = /x\\\ny\n")


# ---------------------------------------------------------------- config.worktree
WT_ON = (
    "[core]\n\trepositoryformatversion = 1\n\tbare = false\n[extensions]\n\tworktreeConfig = true\n"
)


@pytest.mark.xfail(strict=True, reason=GAP + ".git/config.worktree is not read")
def test_config_worktree_reported(tmp_path):
    r = repo(tmp_path, WT_ON)
    before = hs.snapshot(prof(r))
    (r / ".git" / "config.worktree").write_text("[core]\n\tfsmonitor = /x\n")
    assert reported(before, prof(r))


@pytest.mark.xfail(strict=True, reason=GAP + "extensions.worktreeConfig + config.worktree unseen")
def test_worktree_config_switched_on_and_used_reported(tmp_path):
    r = repo(tmp_path)
    before = hs.snapshot(prof(r))
    append(r / ".git" / "config", "[extensions]\n\tworktreeConfig = true\n")
    (r / ".git" / "config.worktree").write_text("[core]\n\tfsmonitor = /x\n")
    assert reported(before, prof(r))


# ---------------------------------------------------------------- submodule git dirs
def with_module(tmp_path):
    r = repo(tmp_path)
    m = r / ".git" / "modules" / "sub"
    (m / "hooks").mkdir(parents=True)
    (m / "config").write_text("[core]\n\tbare = false\n")
    return r, m


@pytest.mark.xfail(strict=True, reason=GAP + ".git/modules/<name>/config is not scanned")
def test_module_config_reported(tmp_path):
    r, m = with_module(tmp_path)
    before = hs.snapshot(prof(r))
    append(m / "config", "[core]\n\tfsmonitor = /x\n")
    assert reported(before, prof(r))


@pytest.mark.xfail(strict=True, reason=GAP + ".git/modules/<name>/hooks is not scanned")
def test_module_hook_reported(tmp_path):
    r, m = with_module(tmp_path)
    before = hs.snapshot(prof(r))
    (m / "hooks" / "post-checkout").write_text("#!/bin/sh\n/x\n")
    assert reported(before, prof(r))


# ---------------------------------------------------------------- core.hooksPath dir
def with_hookspath(tmp_path):
    r = repo(tmp_path, "[core]\n\tbare = false\n\thooksPath = .githooks\n")
    (r / ".githooks").mkdir()
    (r / ".githooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n")
    return r


@pytest.mark.xfail(strict=True, reason=GAP + "files in an existing core.hooksPath dir not scanned")
def test_changed_file_in_hookspath_dir_reported(tmp_path):
    r = with_hookspath(tmp_path)
    before = hs.snapshot(prof(r))
    (r / ".githooks" / "pre-commit").write_text("#!/bin/sh\n/x\n")
    assert reported(before, prof(r))


@pytest.mark.xfail(strict=True, reason=GAP + "files in an existing core.hooksPath dir not scanned")
def test_new_file_in_hookspath_dir_reported(tmp_path):
    r = with_hookspath(tmp_path)
    before = hs.snapshot(prof(r))
    (r / ".githooks" / "post-checkout").write_text("#!/bin/sh\n/x\n")
    assert reported(before, prof(r))


def test_hookspath_set_is_reported():
    """Control: setting core.hooksPath itself is a risky key today."""
    assert hs.risky_key("core.hookspath", ".githooks")


# ---------------------------------------------------------------- keys not in risky_key
MISSING_KEYS = {
    "submodule_update": '[submodule "s"]\n\tupdate = !/x\n',
    "interactive_difffilter": "[interactive]\n\tdiffFilter = /x\n",
    "core_alternaterefscommand": "[core]\n\talternateRefsCommand = /x\n",
    "gpg_ssh_defaultkeycommand": '[gpg "ssh"]\n\tdefaultKeyCommand = /x\n',
    "trailer_cmd": '[trailer "t"]\n\tcmd = /x\n',
    "man_cmd": '[man "t"]\n\tcmd = /x\n',
    "difftool_path": '[difftool "t"]\n\tpath = /x\n',
    "mergetool_path": '[mergetool "t"]\n\tpath = /x\n',
    "sendemail_smtpserver": "[sendemail]\n\tsmtpserver = /x\n",
    "protocol_ext": '[protocol "ext"]\n\tallow = always\n[remote "o"]\n\turl = ext::/x %S\n',
}


@pytest.mark.xfail(strict=True, reason=GAP + "risky_key lacks this key")
@pytest.mark.parametrize("text", list(MISSING_KEYS.values()), ids=list(MISSING_KEYS))
def test_missing_risky_key_reported(tmp_path, text):
    r = repo(tmp_path)
    before = hs.snapshot(prof(r))
    append(r / ".git" / "config", text)
    assert reported(before, prof(r))


@pytest.mark.parametrize("text", list(MISSING_KEYS.values()), ids=list(MISSING_KEYS))
def test_missing_risky_key_is_parsed(text):
    """The parser sees each key; only the risky list lacks it. This keeps the
    xfail above about the list, not about the parser."""
    assert len(hs.parse_git_config(text)) >= 1


# ---------------------------------------------------------------- .vscode symlink
@pytest.mark.xfail(strict=True, reason=GAP + ".vscode as a symlink to a dir is not recorded")
def test_vscode_symlink_to_outside_dir_reported(tmp_path):
    r = repo(tmp_path)
    outside = tmp_path / "outside-vscode"
    outside.mkdir()
    before = hs.snapshot(prof(r))
    (r / ".vscode").symlink_to(outside, target_is_directory=True)
    assert reported(before, prof(r))


def test_vscode_file_symlink_still_reported(tmp_path):
    """Control: a symlink at the last component is recorded today."""
    r = repo(tmp_path)
    (r / ".vscode").mkdir()
    before = hs.snapshot(prof(r))
    (r / ".vscode" / "tasks.json").symlink_to(tmp_path / "nowhere")
    assert any(
        ".vscode/tasks.json: added: symlink" in c for c in hs.diff(before, hs.snapshot(prof(r)))
    )


# ---------------------------------------------------------------- bare repositories
def bare(d):
    """A bare repository (git finds it from inside the dir; ground truth:
    git_config_probe.py cases bare_subdir and bare_mount_root)."""
    (d / "objects").mkdir(parents=True)
    (d / "refs").mkdir()
    (d / "hooks").mkdir()
    (d / "HEAD").write_text("ref: refs/heads/main\n")
    (d / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = true\n")
    return d


@pytest.mark.xfail(strict=True, reason=GAP + "a bare repository in a subdirectory is not scanned")
def test_bare_repo_in_subdir_config_reported(tmp_path):
    m = tmp_path / "m"
    b = bare(m / "b.git")
    before = hs.snapshot(prof(m))
    append(b / "config", "[core]\n\tpager = /x\n")
    assert reported(before, prof(m))


@pytest.mark.xfail(strict=True, reason=GAP + "a bare repository in a subdirectory is not scanned")
def test_bare_repo_in_subdir_hook_reported(tmp_path):
    m = tmp_path / "m"
    b = bare(m / "b.git")
    before = hs.snapshot(prof(m))
    (b / "hooks" / "post-update").write_text("#!/bin/sh\n/x\n")
    assert reported(before, prof(m))


@pytest.mark.xfail(
    strict=True, reason=GAP + "a mount root that is a bare repository is not scanned"
)
def test_mount_root_bare_repo_config_reported(tmp_path):
    m = bare(tmp_path / "m")
    before = hs.snapshot(prof(m))
    append(m / "config", "[core]\n\tpager = /x\n")
    assert reported(before, prof(m))


def test_non_bare_repo_in_subdir_reported(tmp_path):
    """Control: the same change in a subdir repo with a `.git` dir is reported."""
    m = tmp_path / "m"
    g = bare(m / "w" / ".git")
    before = hs.snapshot(prof(m))
    append(g / "config", "[core]\n\tpager = /x\n")
    assert reported(before, prof(m))
