"""Fleet preflight gate (tests/fleet_preflight.py, ticket containerized-023).

The gate runs as a command (as before a merge), on temp homes only. The
"branch" with an injected failure is a temp copy of this repo's `cli/` with
one function wrapped at the end of its module.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "fleet_preflight.py"

sys.path.insert(0, str(ROOT / "tests"))
import fleet_preflight  # noqa: E402

PROFILE = """
[[mount]]
host = "{mount}"
mode = "ro"
{extra}
"""


def job(profile: str, name: str) -> dict:
    return {"profile": profile, "name": name, "kind": "agent", "agent": "claude",
            "argv": ["/usr/bin/python3", "-m", "agentbox.cli", "schedule", "_fire"],
            "env": {"PATH": "/usr/bin:/bin"}}  # fmt: skip


@pytest.fixture
def homes(tmp_path):
    """Config and state homes like a deployed host. Mounts are read-only
    dirs of this repo: a temp dir is under a denied system tree on macOS."""
    cfg, state = tmp_path / "cfg", tmp_path / "state"
    prof = cfg / "profiles"
    (prof / "retired").mkdir(parents=True)
    (cfg / "config.toml").write_text('secret_prefix = "agentbox-test-preflight"\n')
    (prof / "alpha.toml").write_text(PROFILE.format(mount=ROOT / "examples", extra=""))
    (prof / "beta.toml").write_text(
        PROFILE.format(mount=ROOT / "docs", extra='[network]\nmode = "open"\n')
    )
    (prof / "broken.toml").write_text(PROFILE.format(mount=tmp_path / "missing", extra=""))
    (prof / "alpha.toml.bak-20261029").write_text("not toml [")
    (prof / "gamma.bak.toml").write_text("not toml [")
    (prof / "retired" / "old.toml").write_text("not toml [")
    (state / "beta").mkdir(parents=True)
    (state / "beta" / "subnet").write_text("7\n")
    for p, n in (("alpha", "daily"), ("ghost", "orphan")):
        jd = state / p / "schedules" / n
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps(job(p, n)))
    return cfg, state


def run_gate(base, branch, cfg, state, *extra):
    r = subprocess.run(
        [sys.executable, str(GATE), "--base-repo", str(base), "--branch-repo", str(branch),
         "--config-home", str(cfg), "--state-home", str(state), *extra],
        capture_output=True, text=True, cwd="/", timeout=300,
    )  # fmt: skip
    lines = {}
    for line in r.stdout.splitlines():
        word, _, rest = line.partition(" ")
        item, _, detail = rest.partition(": ")
        if word != "summary:":
            lines[item] = (word, detail)
    return r, lines


def listing(*roots):
    out = {}
    for root in roots:
        for p in [root, *root.rglob("*")]:
            st = os.lstat(p)
            out[str(p)] = (stat.S_IFMT(st.st_mode), st.st_mode & 0o7777, st.st_size, st.st_mtime_ns)
    return out


def set_read_only(root: Path, ro: bool):
    for p in sorted([root, *root.rglob("*")], key=lambda x: len(x.parts), reverse=not ro):
        if p.is_dir():
            p.chmod(0o555 if ro else 0o755)
        else:
            p.chmod(0o444 if ro else 0o644)


def test_same_repo_all_same_and_homes_untouched(homes, tmp_path):
    cfg, state = homes
    before = listing(cfg, state)
    set_read_only(cfg, True)
    set_read_only(state, True)
    try:
        r, lines = run_gate(ROOT, ROOT, cfg, state, "--json", str(tmp_path / "out.json"))
    finally:
        set_read_only(cfg, False)
        set_read_only(state, False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert set(lines) == {"profile:alpha", "profile:beta", "profile:broken",
                          "job:alpha/daily", "job:ghost/orphan"}  # fmt: skip
    assert all(word == "SAME" for word, _ in lines.values()), lines
    assert lines["profile:alpha"] == ("SAME", "ok") and lines["job:alpha/daily"] == ("SAME", "ok")
    assert lines["profile:beta"] == ("SAME", "ok")
    assert (
        "fails on both" in lines["profile:broken"][1]
        and "does not exist" in (lines["profile:broken"][1])
    )
    assert "fails on both: ValueError: profile ghost did not load" in lines["job:ghost/orphan"][1]
    # nothing written, created, or chmod-ed under the homes (read-only too)
    assert listing(cfg, state) == before
    rows = {x["item"]: x for x in json.loads((tmp_path / "out.json").read_text())["rows"]}
    for p in ("profile:alpha", "profile:beta"):
        renders = rows[p]["base"]["renders"]
        assert "compose.json" in renders and "egress/squid.conf" in renders
        assert all(f == "compose.json" or f.startswith("egress/") for f in renders)
        assert renders == rows[p]["branch"]["renders"]


def test_subnet_file_is_used(homes, tmp_path):
    """The render uses <state>/<profile>/subnet: another index, another hash."""
    cfg, state = homes
    out1 = tmp_path / "1.json"
    run_gate(ROOT, ROOT, cfg, state, "--json", str(out1))
    (state / "beta" / "subnet").write_text("9\n")
    out2 = tmp_path / "2.json"
    run_gate(ROOT, ROOT, cfg, state, "--json", str(out2))

    def h(f):
        rows = json.loads(f.read_text())["rows"]
        return next(x for x in rows if x["item"] == "profile:beta")["base"]["renders"]

    assert h(out1)["compose.json"] != h(out2)["compose.json"]


def branch_copy(tmp_path, patches: dict[str, str]) -> Path:
    """A repo copy whose modules get `patches[module]` appended."""
    b = tmp_path / "branch"
    shutil.copytree(ROOT / "cli" / "agentbox", b / "cli" / "agentbox",
                    ignore=shutil.ignore_patterns("__pycache__"))  # fmt: skip
    shutil.copytree(ROOT / "presets", b / "presets")
    (b / "images" / "agent").mkdir(parents=True)
    (b / "images" / "agent" / "build.sh").write_text("#!/bin/sh\n")
    for mod, code in patches.items():
        with (b / "cli" / "agentbox" / f"{mod}.py").open("a") as f:
            f.write("\n\n" + code)
    return b


INJECT_FAIL = {
    "mcpgw": (
        "_preflight_orig_check = check\n\n\n"
        "def check(profile):\n"
        "    if profile.name == 'beta':\n"
        "        raise McpError('injected failure')\n"
        "    _preflight_orig_check(profile)\n"
    ),
    "profile": (
        "_preflight_orig_cmp = code_mount_problem\n\n\n"
        "def code_mount_problem(profile, extra):\n"
        "    return 'injected job failure'\n"
    ),
}


def test_injected_failure_is_regression_exit_1(homes, tmp_path):
    cfg, state = homes
    br = branch_copy(tmp_path, INJECT_FAIL)
    r, lines = run_gate(ROOT, br, cfg, state)
    assert r.returncode == 1, r.stdout + r.stderr
    assert lines["profile:beta"] == ("REGRESSION", "McpError: injected failure")
    assert lines["job:alpha/daily"] == ("REGRESSION", "ValueError: injected job failure")
    assert lines["profile:alpha"] == ("SAME", "ok")
    assert "summary: SAME 3, CHANGED 0, FIXED 0, REGRESSION 2" in r.stdout
    # the other way round, the same change is a fix
    r, lines = run_gate(br, ROOT, cfg, state)
    assert r.returncode == 0
    assert lines["profile:beta"][0] == "FIXED" and lines["job:alpha/daily"][0] == "FIXED"


def test_render_change_is_changed_exit_0(homes, tmp_path):
    cfg, state = homes
    br = branch_copy(tmp_path, {"egress": (
        "_preflight_orig_render = render\n\n\n"
        "def render(*a, **kw):\n"
        "    files = _preflight_orig_render(*a, **kw)\n"
        "    files['squid.conf'] += '# preflight test\\n'\n"
        "    return files\n"
    )})  # fmt: skip
    r, lines = run_gate(ROOT, br, cfg, state)
    assert r.returncode == 0, r.stdout + r.stderr
    for p in ("profile:alpha", "profile:beta"):
        word, files = lines[p]
        assert word == "CHANGED" and "egress/squid.conf" in files
        assert "egress/agent.allow" not in files
    assert lines["job:alpha/daily"] == ("SAME", "ok")


def test_gate_errors_exit_2(homes, tmp_path):
    cfg, state = homes
    r, _ = run_gate(ROOT, tmp_path / "nothing", cfg, state)
    assert r.returncode == 2 and "has no cli/agentbox package" in r.stderr
    r, _ = run_gate(ROOT, ROOT, cfg, state, "--json", str(state / "out.json"))
    assert r.returncode == 2 and "inside a home" in r.stderr
    assert not (state / "out.json").exists()
    br = branch_copy(tmp_path, {"box": "raise SystemExit(3)\n"})
    r, _ = run_gate(ROOT, br, cfg, state)
    assert r.returncode == 2 and "failed (rc 3)" in r.stderr


def test_child_never_calls_writers_or_backends():
    """Static guard on the child code: none of the calls that write the state
    home, read a secret, or run Docker."""
    for bad in ("state_dir(", "boxmod.load(", "box.load(", "delivery", "secretstore",
                "docker", "write_", "mkdir", "_up(", "check_and_record", "allocate("):  # fmt: skip
        assert bad not in fleet_preflight.CHILD, bad


def test_compare_words():
    ok = {"status": "ok", "renders": {"compose.json": "a"}}
    bad = {"status": "error", "error": "E"}
    rows = fleet_preflight.compare(
        {"a": ok, "b": ok, "c": bad, "d": ok, "e": bad},
        {"a": ok, "b": bad, "c": ok, "d": {"status": "ok", "renders": {"compose.json": "z"}},
         "e": {"status": "error", "error": "F"}},
    )  # fmt: skip
    assert [r["result"] for r in rows] == ["SAME", "REGRESSION", "FIXED", "CHANGED", "CHANGED"]
