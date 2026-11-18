"""Fleet preflight gate (tests/fleet_preflight.py, ticket containerized-023).

The gate runs as a command (as before a merge), on temp homes only. A
"branch" with an injected change is a temp copy of this repo's `cli/` with one
function wrapped at the end of its module. Mounts are dirs of this repo: a
temp dir is under a denied system tree on macOS. A `rw` mount of this repo is
allowed when neither child's repo identity is this repo (gate item (c)).
"""

import json
import os
import plistlib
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
{box}
[[mount]]
host = "{mount}"
mode = "{mode}"
{extra}
"""


def profile(mount, mode="ro", box="", extra=""):
    return PROFILE.format(mount=mount, mode=mode, box=box, extra=extra)


def job(profile: str, name: str, agent="claude") -> dict:
    return {"profile": profile, "name": name, "kind": "agent", "agent": agent, "model": None,
            "argv": ["/usr/bin/python3", "-m", "agentbox.cli", "schedule", "_fire"],
            "env": {"PATH": "/usr/bin:/bin"}}  # fmt: skip


PLISTS = {
    "com.agentbox.alpha.daily": ["/x/agentbox", "schedule", "_fire", "alpha", "daily"],
    "com.agentbox._update": ["/x/agentbox", "update", "--python-patch"],
    "com.agentbox._report": ["/x/agentbox", "schedule", "report", "--post"],
    "com.agentbox.bad.cmd": ["/x/agentbox", "no-such-command"],
    "com.other.thing": ["/x/other"],  # not an agentbox LaunchAgent: ignored
}


@pytest.fixture
def homes(tmp_path):
    """Config, state and LaunchAgents dirs like a deployed host."""
    cfg, state, la = tmp_path / "cfg", tmp_path / "state", tmp_path / "la"
    prof = cfg / "profiles"
    (prof / "retired").mkdir(parents=True)
    la.mkdir()
    (cfg / "config.toml").write_text('secret_prefix = "agentbox-test-preflight"\n')
    (prof / "alpha.toml").write_text(profile(ROOT / "examples"))
    (prof / "beta.toml").write_text(profile(ROOT / "docs", extra='[network]\nmode = "open"\n'))
    (prof / "solo.toml").write_text(profile(ROOT / "examples", box='[box]\nagents = ["claude"]'))
    (prof / "broken.toml").write_text(profile(tmp_path / "missing"))
    (prof / "alpha.toml.bak-20261029").write_text("not toml [")
    (prof / "gamma.bak.toml").write_text("not toml [")
    (prof / "retired" / "old.toml").write_text("not toml [")
    (state / "beta").mkdir(parents=True)
    (state / "beta" / "subnet").write_text("7\n")
    for p, n, agent in (("alpha", "daily", "claude"), ("ghost", "orphan", "claude"),
                        ("solo", "wrong-agent", "codex")):  # fmt: skip
        jd = state / p / "schedules" / n
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps(job(p, n, agent)))
    for label, argv in PLISTS.items():
        (la / f"{label}.plist").write_bytes(
            plistlib.dumps({"Label": label, "ProgramArguments": argv})
        )
    return cfg, state, la


def run_gate(base, branch, homes, *extra, python=True, env=None):
    cfg, state, la = homes
    argv = [sys.executable, str(GATE), "--base-repo", str(base), "--branch-repo", str(branch),
            "--config-home", str(cfg), "--state-home", str(state), "--launchagents-dir", str(la),
            *(["--python", sys.executable] if python else []), *extra]  # fmt: skip
    r = subprocess.run(argv, capture_output=True, text=True, cwd="/", timeout=300, env=env)
    lines = {}
    for line in r.stdout.splitlines():
        word, _, rest = line.partition(" ")
        item, _, detail = rest.partition(": ")
        if word in fleet_preflight.WORDS:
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


EXPECTED = {
    "profile:alpha": ("SAME", "ok"),
    "profile:beta": ("SAME", "ok"),
    "profile:solo": ("SAME", "ok"),
    "job:alpha/daily": ("SAME", "ok"),
    "launchd:com.agentbox.alpha.daily": ("SAME", "ok"),
    "launchd:com.agentbox._update": ("SAME", "ok"),
    "launchd:com.agentbox._report": ("SAME", "ok"),
}


def test_same_repo_and_homes_untouched(homes, tmp_path):
    before = listing(*homes)
    for h in homes:
        set_read_only(h, True)
    try:
        r, lines = run_gate(ROOT, ROOT, homes, "--json", str(tmp_path / "out.json"))
    finally:
        for h in homes:
            set_read_only(h, False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"interpreter: {sys.executable} (from --python)" in r.stdout
    assert set(lines) == set(EXPECTED) | {"profile:broken", "job:ghost/orphan",
                                          "job:solo/wrong-agent",
                                          "launchd:com.agentbox.bad.cmd"}  # fmt: skip
    for k, v in EXPECTED.items():
        assert lines[k] == v, (k, lines[k])
    word, detail = lines["profile:broken"]
    assert word == "BROKEN" and "does not exist" in detail
    assert (
        lines["job:ghost/orphan"][0] == "BROKEN"
        and "no profile 'ghost'" in (lines["job:ghost/orphan"][1])
    )
    # production refuses this fire: the gate must not say ok
    assert lines["job:solo/wrong-agent"] == (
        "BROKEN",
        "ValueError: codex is not in [box] agents of solo",
    )
    word, detail = lines["launchd:com.agentbox.bad.cmd"]
    assert word == "BROKEN" and "argument parser refused it" in detail
    assert "summary: SAME 7, CHANGED 0, FIXED 0, REGRESSION 0, BROKEN 4" in r.stdout
    # nothing written, created, or chmod-ed under the homes (they were read-only too)
    assert listing(*homes) == before
    rows = {x["item"]: x for x in json.loads((tmp_path / "out.json").read_text())["rows"]}
    for p in ("profile:alpha", "profile:beta"):
        renders = rows[p]["base"]["renders"]
        assert "compose.json" in renders and "egress/squid.conf" in renders
        assert all(f == "compose.json" or f.startswith("egress/") for f in renders)


def test_subnet_file_is_used(homes, tmp_path):
    """The render uses <state>/<profile>/subnet: another index, another hash."""
    out1, out2 = tmp_path / "1.json", tmp_path / "2.json"
    run_gate(ROOT, ROOT, homes, "--json", str(out1))
    (homes[1] / "beta" / "subnet").write_text("9\n")
    run_gate(ROOT, ROOT, homes, "--json", str(out2))

    def h(f):
        rows = json.loads(f.read_text())["rows"]
        return next(x for x in rows if x["item"] == "profile:beta")["base"]["renders"]

    assert h(out1)["compose.json"] != h(out2)["compose.json"]


def repo_copy(tmp_path, name: str, patches: dict[str, str] | None = None) -> Path:
    """A repo copy whose modules get `patches[module]` appended."""
    b = tmp_path / name
    shutil.copytree(ROOT / "cli" / "agentbox", b / "cli" / "agentbox",
                    ignore=shutil.ignore_patterns("__pycache__"))  # fmt: skip
    shutil.copytree(ROOT / "presets", b / "presets")
    (b / "images" / "agent").mkdir(parents=True)
    (b / "images" / "agent" / "build.sh").write_text("#!/bin/sh\n")
    for mod, code in (patches or {}).items():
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
    "profile": ("def code_mount_problem(profile, extra):\n    return 'injected job failure'\n"),
}


def test_injected_failure_is_regression_exit_1(homes, tmp_path):
    br = repo_copy(tmp_path, "branch", INJECT_FAIL)
    r, lines = run_gate(ROOT, br, homes)
    assert r.returncode == 1, r.stdout + r.stderr
    assert lines["profile:beta"] == ("REGRESSION", "McpError: injected failure")
    assert lines["job:alpha/daily"] == ("REGRESSION", "ValueError: injected job failure")
    assert lines["profile:alpha"] == ("SAME", "ok")
    r, lines = run_gate(br, ROOT, homes)  # the other way round, the change is a fix
    assert r.returncode == 0
    assert lines["profile:beta"][0] == "FIXED" and lines["job:alpha/daily"][0] == "FIXED"


RW_PROFILE = {"rwp": profile(ROOT / "examples", mode="rw")}


def add_rw_profile(homes):
    cfg, state, _ = homes
    (cfg / "profiles" / "rwp.toml").write_text(RW_PROFILE["rwp"])
    jd = state / "rwp" / "schedules" / "nightly"
    jd.mkdir(parents=True)
    (jd / "job.json").write_text(json.dumps(job("rwp", "nightly")))


def test_box_load_refusing_rw_mounts_is_regression(homes, tmp_path):
    """Reviewer mutation: box.load refuses every rw mount. The gate calls the
    real box.load, so the profile and its job become REGRESSION."""
    add_rw_profile(homes)
    base = repo_copy(tmp_path, "base")
    br = repo_copy(tmp_path, "branch", {"box": (
        "_preflight_orig_load = load\n\n\n"
        "def load(name):\n"
        "    b = _preflight_orig_load(name)\n"
        "    if any(m.mode == 'rw' for m in b.profile.mounts):\n"
        "        raise BoxError('injected: rw mounts refused')\n"
        "    return b\n"
    )})  # fmt: skip
    r, lines = run_gate(base, br, homes)
    assert lines["profile:rwp"] == ("REGRESSION", "BoxError: injected: rw mounts refused")
    assert lines["job:rwp/nightly"][0] == "REGRESSION"
    assert "injected: rw mounts refused" in lines["job:rwp/nightly"][1]
    assert lines["profile:alpha"] == ("SAME", "ok")
    assert r.returncode == 1


def test_sched_preflight_refusing_fires_is_regression(homes, tmp_path):
    """Reviewer mutation: cli.sched_preflight refuses every fire."""
    br = repo_copy(tmp_path, "branch", {"cli": (
        "def sched_preflight(profile, agent, model=None, code=()):\n"
        "    return 'injected: fire refused', []\n"
    )})  # fmt: skip
    r, lines = run_gate(ROOT, br, homes)
    assert r.returncode == 1
    assert lines["job:alpha/daily"] == ("REGRESSION", "ValueError: injected: fire refused")
    assert lines["profile:alpha"] == ("SAME", "ok")


def test_parser_change_is_regression(homes, tmp_path):
    """A LaunchAgent command line that the branch parser refuses."""
    br = repo_copy(tmp_path, "branch", {"cli": (
        "_preflight_orig_build = build_parser\n\n\n"
        "def build_parser():\n"
        "    p = _preflight_orig_build()\n"
        "    orig = p.parse_args\n\n"
        "    def parse_args(args=None, namespace=None):\n"
        "        if args and args[0] == 'update':\n"
        "            p.error('injected: no update command')\n"
        "        return orig(args, namespace)\n\n"
        "    p.parse_args = parse_args\n"
        "    return p\n"
    )})  # fmt: skip
    r, lines = run_gate(ROOT, br, homes)
    assert r.returncode == 1
    word, detail = lines["launchd:com.agentbox._update"]
    assert word == "REGRESSION" and "injected: no update command" in detail
    assert lines["launchd:com.agentbox._report"] == ("SAME", "ok")


def test_branch_child_uses_base_repo_identity(homes, tmp_path):
    """Item (c): a rw mount that overlaps only the branch worktree is fine
    after the merge (the code then runs from base): SAME, not REGRESSION.
    One that overlaps the base repo fails on both: BROKEN, not FIXED."""
    add_rw_profile(homes)
    other = repo_copy(tmp_path, "other")
    r, lines = run_gate(other, ROOT, homes)  # mount is inside the branch (ROOT) only
    assert lines["profile:rwp"] == ("SAME", "ok"), r.stdout + r.stderr
    assert lines["job:rwp/nightly"] == ("SAME", "ok")
    r, lines = run_gate(ROOT, other, homes)  # mount is inside the base (ROOT)
    word, detail = lines["profile:rwp"]
    assert word == "BROKEN" and "agentbox repo" in detail
    assert r.returncode == 0


def test_render_change_is_changed_exit_0(homes, tmp_path):
    br = repo_copy(tmp_path, "branch", {"egress": (
        "_preflight_orig_render = render\n\n\n"
        "def render(*a, **kw):\n"
        "    files = _preflight_orig_render(*a, **kw)\n"
        "    files['squid.conf'] += '# preflight test\\n'\n"
        "    return files\n"
    )})  # fmt: skip
    r, lines = run_gate(ROOT, br, homes)
    assert r.returncode == 0, r.stdout + r.stderr
    for p in ("profile:alpha", "profile:beta"):
        word, files = lines[p]
        assert word == "CHANGED" and "egress/squid.conf" in files
        assert "egress/agent.allow" not in files
    assert lines["job:alpha/daily"] == ("SAME", "ok")


def test_gate_errors_exit_2(homes, tmp_path):
    cfg, state, la = homes
    r, _ = run_gate(ROOT, tmp_path / "nothing", homes)
    assert r.returncode == 2 and "has no cli/agentbox package" in r.stderr
    for h in (state, la):
        r, _ = run_gate(ROOT, ROOT, homes, "--json", str(h / "out.json"))
        assert r.returncode == 2 and "inside a home" in r.stderr
        assert not (h / "out.json").exists()
    br = repo_copy(tmp_path, "crash", {"box": "raise SystemExit(3)\n"})
    r, _ = run_gate(ROOT, br, homes)
    assert r.returncode == 2 and "failed (rc 3)" in r.stderr


def test_wrong_code_imported_is_gate_error(homes, tmp_path):
    """Item (b): when `agentbox` does not come from the given repo (an editable
    install of main in that interpreter), the gate stops with exit 2."""
    br = repo_copy(tmp_path, "elsewhere")
    with (br / "cli" / "agentbox" / "__init__.py").open("a") as f:
        f.write('\n__file__ = "/elsewhere/agentbox/__init__.py"\n')
    r, _ = run_gate(ROOT, br, homes)
    assert r.returncode == 2 and "imported from /elsewhere/agentbox" in r.stderr


def test_interpreter_from_launcher_shebang_never_runs_it(homes, tmp_path):
    """Item (a): the shebang of `agentbox` on PATH picks the interpreter; the
    launcher itself is only read. Without one, the gate says it falls back."""
    bindir, marker = tmp_path / "bin", tmp_path / "launcher-ran"
    bindir.mkdir()
    launcher = bindir / "agentbox"
    launcher.write_text(f"#!{sys.executable}\nopen({str(marker)!r}, 'w').close()\n")
    launcher.chmod(0o755)
    env = {**os.environ, "PATH": f"{bindir}:/usr/bin:/bin"}
    r, lines = run_gate(ROOT, ROOT, homes, python=False, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"interpreter: {sys.executable} (from the shebang of {launcher})" in r.stdout
    assert not marker.exists()
    r, _ = run_gate(ROOT, ROOT, homes, python=False, env={**os.environ, "PATH": "/usr/bin:/bin"})
    assert "FALLBACK" in r.stdout


def test_child_guards_and_banned_calls():
    """Static guard on the child code: the read-only guards and stubs are in
    place, and none of the calls that write the state home, read a secret or
    run Docker appear."""
    child = fleet_preflight.CHILD
    for need in (
        "paths.state_dir = lambda name, create=True: _state_dir(name, create=False)",
        "secretstore.fetcher = ",
        "subprocess.Popen = refuse(",
        "builtins.open = io.open = ro_open",
        "os.open = ro_os_open",
        "boxmod.load(name)",
        "cli.sched_preflight(",
        "build_parser().parse_args(",
    ):
        assert need in child, need
    for bad in (
        "create=True)",
        "delivery.",
        "docker.",
        "write_",
        ".mkdir(",
        "_up(",
        "check_and_record",
        "allocate(",
        "dispatch(",
        "args.func(",
        "ns.func(",
    ):
        assert bad not in child, bad


def test_compare_words():
    ok = {"status": "ok", "renders": {"compose.json": "a"}}
    bad = {"status": "error", "error": "E"}
    rows = fleet_preflight.compare(
        {"a": ok, "b": ok, "c": bad, "d": ok, "e": bad},
        {"a": ok, "b": bad, "c": ok, "d": {"status": "ok", "renders": {"compose.json": "z"}},
         "e": {"status": "error", "error": "F"}},
    )  # fmt: skip
    assert [r["result"] for r in rows] == ["SAME", "REGRESSION", "FIXED", "CHANGED", "BROKEN"]
    assert rows[-1]["detail"] == "base: E | branch: F"


# ---------------------------------------------------------------- round 3
FINDER_PRELUDE = """
import importlib.util, os, sys, types
_PKG = {pkg!r}
_m = types.ModuleType({mod!r})
sys.modules[{mod!r}] = _m


class _EditableFinder:  # like setuptools' editable finder: serves agentbox.* from main
    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        if not fullname.startswith("agentbox."):
            return None
        f = os.path.join(_PKG, fullname.split(".", 1)[1].replace(".", "/") + ".py")
        return importlib.util.spec_from_file_location(fullname, f) if os.path.isfile(f) else None


_EditableFinder.__module__ = {mod!r}
sys.meta_path.append(_EditableFinder)
"""


def finder_python(tmp_path, mod: str) -> Path:
    """A `--python` wrapper: the real interpreter with a fake editable-install
    finder (module name `mod`) that serves agentbox.* from this repo, as the
    uv tool venv does for main. The real venv is not used."""
    w = tmp_path / f"python-{mod}"
    prelude = FINDER_PRELUDE.format(pkg=str(ROOT / "cli" / "agentbox"), mod=mod)
    w.write_text(
        f"#!{sys.executable}\nimport os, sys\nPRELUDE = {prelude!r}\na = sys.argv[1:]\n"
        "i = a.index('-c')\n"
        "os.execv(sys.executable, [sys.executable, *a[:i], '-c', PRELUDE + a[i + 1], *a[i + 2:]])\n"
    )
    w.chmod(0o755)
    return w


def test_editable_finder_removed_missing_module_is_not_same(homes, tmp_path):
    """Reviewer case: the branch lacks router.py; an editable finder of main
    would serve it (false SAME). The child removes `__editable__*` finders, so
    the import fails: gate error, never SAME."""
    br = repo_copy(tmp_path, "branch")
    (br / "cli" / "agentbox" / "router.py").unlink()
    py = finder_python(tmp_path, "__editable___agentbox_9_9_9_finder")
    r, lines = run_gate(ROOT, br, homes, "--python", str(py), python=False)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "cannot import name 'router'" in r.stderr or "No module named 'agentbox.router'" in (
        r.stderr
    )
    assert "imported from outside" not in r.stderr  # the finder was removed, not caught later
    assert not any(w == "SAME" for w, _ in lines.values())
    r, lines = run_gate(ROOT, ROOT, homes, "--python", str(py), python=False)
    assert r.returncode == 0 and lines["profile:alpha"] == ("SAME", "ok")  # control


def test_module_from_another_repo_is_gate_error(homes, tmp_path):
    """A finder the child does not know by name serves router.py from this
    repo: the final module check catches it (gate exit 2)."""
    br = repo_copy(tmp_path, "branch")
    (br / "cli" / "agentbox" / "router.py").unlink()
    py = finder_python(tmp_path, "some_other_finder")
    r, lines = run_gate(ROOT, br, homes, "--python", str(py), python=False)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "agentbox modules imported from outside" in r.stderr
    assert f"agentbox.router from {ROOT / 'cli' / 'agentbox' / 'router.py'}" in r.stderr
    assert lines == {}


def test_new_secret_ref_is_changed(homes, tmp_path):
    """A branch that reads one more secret ref at fire time: CHANGED, with
    the item named; the ref text is only in --json."""
    br = repo_copy(tmp_path, "branch", {"cli": (
        "_preflight_orig_sched_check = sched_check\n\n\n"
        "def sched_check(prof, cfg, agent, model):\n"
        "    secretstore.fetcher(cfg, prof.name)('keychain:extra-credential')\n"
        "    return _preflight_orig_sched_check(prof, cfg, agent, model)\n"
    )})  # fmt: skip
    out = tmp_path / "out.json"
    r, lines = run_gate(ROOT, br, homes, "--json", str(out))
    assert r.returncode == 0, r.stdout + r.stderr
    assert lines["job:alpha/daily"] == ("CHANGED", "secret_refs")
    assert lines["profile:alpha"] == ("SAME", "ok")
    assert "extra-credential" not in r.stdout
    rows = {x["item"]: x for x in json.loads(out.read_text())["rows"]}
    assert "keychain:extra-credential" in rows["job:alpha/daily"]["branch"]["secret_refs"]
    assert "keychain:extra-credential" not in rows["job:alpha/daily"]["base"]["secret_refs"]


def add_env_jobs(homes):
    _, state, _ = homes
    for n, env in (("a-path", {"PATH": "/job/a/bin"}), ("b-nopath", {}),
                   ("c-home", {"HOME": str(ROOT / "examples")})):  # fmt: skip
        jd = state / "alpha" / "schedules" / n
        jd.mkdir(parents=True)
        j = job("alpha", n)
        j["env"] = env
        (jd / "job.json").write_text(json.dumps(j))


CALLER_PATH = "/usr/bin:/bin:/caller-marker"


def test_job_items_use_job_path_and_home(homes, tmp_path):
    """Job items get PATH and HOME from job.json `env` (as a real fire), and
    the caller's values come back after each job; profile items keep the
    caller's environment."""
    add_env_jobs(homes)
    env = {**os.environ, "PATH": CALLER_PATH}
    br = repo_copy(tmp_path, "branch", {"cli": (
        "def sched_preflight(profile, agent, model=None, code=()):\n"
        "    return f\"PATH={os.environ.get('PATH')} HOME={os.environ.get('HOME')}\", []\n"
    )})  # fmt: skip
    r, lines = run_gate(ROOT, br, homes, env=env)
    assert lines["job:alpha/a-path"][0] == "REGRESSION"
    assert lines["job:alpha/a-path"][1].startswith("ValueError: PATH=/job/a/bin HOME=")
    assert lines["job:alpha/b-nopath"][1].startswith(f"ValueError: PATH={CALLER_PATH} HOME=")
    assert f"PATH={CALLER_PATH} HOME={ROOT / 'examples'}" in lines["job:alpha/c-home"][1]
    assert f"HOME={os.environ['HOME']}" in lines["job:alpha/daily"][1]
    # unpatched: the job HOME makes the profile's mount equal to HOME (refused,
    # as a real fire would); the profile item keeps the caller's HOME
    r, lines = run_gate(ROOT, ROOT, homes, env=env)
    word, detail = lines["job:alpha/c-home"]
    assert word == "BROKEN" and "never mountable" in detail
    assert lines["job:alpha/a-path"] == ("SAME", "ok") and lines["profile:alpha"] == ("SAME", "ok")
