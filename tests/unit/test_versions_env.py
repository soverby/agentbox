"""versions.env comments and `gh_release` tag handling (containerized-036)."""

import re

from agentbox import update
from conftest import ROOT

ENV_FILE = ROOT / "images/agent/versions.env"


def _comments(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.lstrip().startswith("#")]


def _names_version(comment: str, value: str) -> bool:
    """True when `value` is in `comment` as a whole number (not in 11.4.0, 1.4.01 or 1.4.0.1)."""
    return re.search(rf"(?<![0-9.]){re.escape(value)}(?![0-9]|\.[0-9])", comment) is not None


def test_no_versions_env_comment_names_a_current_version():
    """`agentbox update` rewrites values only, so a version in a comment goes stale at the next
    bump (and `--python-line` changes PYTHON_LINE). Write <KEY> instead (for example
    v<NODE_VERSION>). Not checked: UBUNTU_IMAGE (its `ubuntu:24.04` tag is a fixed line),
    the *_SHA256 keys and PYTHON_LINE_EOL."""
    text = ENV_FILE.read_text()
    env = update.read_env(text)
    versions = {k: v for k, v in env.items() if k.endswith("_VERSION") or k == "PYTHON_LINE"}
    assert "PYTHON_LINE" in versions and "NODE_VERSION" in versions, "pins not parsed"
    found = [(k, c) for c in _comments(text) for k, v in versions.items() if _names_version(c, v)]
    assert not found, f"comment names the current value of a pin: {found}"


def test_names_version_matches_whole_tokens_only():
    assert _names_version("# gh_1.4.0_linux (v1.4.0)", "1.4.0")
    assert _names_version("# peer accepts 1.4.0.", "1.4.0")
    assert not _names_version("# node 11.4.0", "1.4.0")
    assert not _names_version("# 1.4.01", "1.4.0")
    assert not _names_version("# 1.4.0.1", "1.4.0")


def test_update_keeps_every_comment_when_it_writes_versions_env():
    text = ENV_FILE.read_text()
    env = update.read_env(text)
    out = update.write_env(text, {"NODE_VERSION": "24.99.9", "GH_VERSION": "9.9.9"})
    assert _comments(out) == _comments(text)
    assert update.read_env(out) == {**env, "NODE_VERSION": "24.99.9", "GH_VERSION": "9.9.9"}


def test_build_sh_skips_comment_lines_like_read_env():
    """build.sh passes each non-comment line as a --build-arg; no comment may parse as a pin."""
    sh = (ROOT / "images/agent/build.sh").read_text()
    assert "''|'#'*) continue" in sh
    for c in _comments(ENV_FILE.read_text()):
        assert update.read_env(c) == {}, c


def _release(tag):
    return {"tag_name": tag, "assets": [{"name": "a.tar", "digest": "sha256:" + "a" * 64}]}


def test_gh_release_strips_one_leading_v():
    assert update.gh_release("o/r", "a.tar", fetch=lambda u: _release("v2.1")) == ("2.1", "a" * 64)
    assert update.gh_release("o/r", "a.tar", fetch=lambda u: _release("2.1")) == ("2.1", "a" * 64)


def test_gh_release_does_not_strip_every_leading_v():
    """`vv2.1` gives `v2.1`, not `2.1`. `v2.1` still passes value_problem (the version
    charset has letters), so the odd tag is not refused there; it is written as `v2.1`."""
    asset = "a_{version}.tar"
    d = {"tag_name": "vv2.1", "assets": [{"name": "a_v2.1.tar", "digest": "sha256:" + "a" * 64}]}
    version, _ = update.gh_release("o/r", asset, fetch=lambda u: d)
    assert version == "v2.1"
    assert update.value_problem("GH_VERSION", version) is None
