"""Host processes run with the working directory `/` (PLAN §2.3).

A session usually starts in a `rw` mount, a folder the agent can write. No
host process starts there: host git would find a planted `.git`, and other
tools look up per-directory config.
"""

import ast
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from agentbox import box as boxmod
from agentbox import docker, paths

CLI = Path(__file__).resolve().parents[2] / "cli" / "agentbox"
SPAWN = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
OS_SPAWN = {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "startfile"}
# Modules that start processes (or open a browser) outside subprocess and os.
NO_IMPORT = {"webbrowser", "pty", "multiprocessing", "asyncio", "concurrent", "_posixsubprocess"}
# (file, function) -> why the call may name no cwd. Keep this list short.
NO_CWD_OK = {
    # The owner's command runs in the stack directory: os.chdir(stack.dir) first (§2.11).
    ("stack.py", "run"): "os.chdir to the stack directory",
    # Open gap (PLAN §2.3): run_headless belongs to the prompt-file reader change.
    # When this branch merges with that change: add cwd="/" to its Popen and
    # remove this entry (the test fails while the entry is stale).
    ("cli.py", "run_headless"): "docker compose exec with absolute -f",
}


def _dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def _is_spawn(name: str) -> bool:
    head, _, tail = name.rpartition(".")
    if head == "subprocess":
        return tail in SPAWN
    if head == "os":
        return tail.startswith(("exec", "spawn")) or tail in OS_SPAWN
    return False


def _annotations(tree) -> set[int]:
    """ids of nodes inside type annotations (`p: subprocess.Popen` is no call)."""
    roots = []
    for n in ast.walk(tree):
        if isinstance(n, ast.arg | ast.AnnAssign) and n.annotation is not None:
            roots.append(n.annotation)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.returns is not None:
            roots.append(n.returns)
    return {id(x) for r in roots for x in ast.walk(r)}


def _visit(node, fn: str, parent_call):
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        fn = node.name
    yield node, fn, parent_call
    for child in ast.iter_child_nodes(node):
        yield from _visit(child, fn, node if isinstance(node, ast.Call) else None)


def problems(fname: str, source: str, no_cwd_ok=None) -> tuple[list[str], set]:
    """(problems, allowed exceptions seen) for one module of the CLI."""
    no_cwd_ok = NO_CWD_OK if no_cwd_ok is None else no_cwd_ok
    tree = ast.parse(source, filename=fname)
    ann = _annotations(tree)
    out, seen = [], set()
    for node, fn, parent in _visit(tree, "<module>", None):
        where = f"{fname}:{getattr(node, 'lineno', 0)} {fn}"
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in NO_IMPORT:
                    out.append(f"{where}: import {a.name}")
                if a.name in ("subprocess", "os") and a.asname:
                    out.append(f"{where}: import {a.name} as {a.asname}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod.split(".")[0] in NO_IMPORT:
                out.append(f"{where}: from {mod} import")
            if mod in ("subprocess", "os"):
                for a in node.names:
                    if a.name == "*" or _is_spawn(f"{mod}.{a.name}"):
                        out.append(f"{where}: from {mod} import {a.name}")
        elif isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in ("__import__", "importlib.import_module", "import_module"):
                out.append(f"{where}: dynamic import {name}")
            mod = _dotted(node.args[0]) if node.args else ""
            if name == "getattr" and mod in ("subprocess", "os"):
                key = node.args[1] if len(node.args) > 1 else None
                const = isinstance(key, ast.Constant) and isinstance(key.value, str)
                if not const or _is_spawn(f"{mod}.{key.value}"):
                    out.append(f"{where}: getattr on {mod}")
            if not _is_spawn(name):
                continue
            has_cwd = any(k.arg == "cwd" for k in node.keywords)
            if (fname, fn) in no_cwd_ok:
                seen.add((fname, fn))
                if has_cwd:
                    out.append(f"{where}: {name} names cwd now: remove the NO_CWD_OK entry")
                continue
            if not has_cwd or name.startswith(("os.exec", "os.spawn")):
                out.append(f"{where}: {name} names no cwd")
        elif isinstance(node, ast.Attribute) and _is_spawn(_dotted(node)):
            # a reference that is not the function of a call: `_r = subprocess.run`
            is_func = isinstance(parent, ast.Call) and parent.func is node
            if not is_func and id(node) not in ann:
                out.append(f"{where}: bare reference to {_dotted(node)}")
    return out, seen


def test_every_process_call_names_cwd():
    """A host process call must name `cwd` (or go through docker.run, whose
    default is `/`). No alias, bare reference, dynamic import or other
    process module may hide one."""
    found, seen = [], set()
    for f in sorted(CLI.glob("*.py")):
        p, s = problems(f.name, f.read_text())
        found += p
        seen |= s
    assert found == []
    assert seen == set(NO_CWD_OK), "an allowed exception has no call: remove it"


EVASIONS = [
    "import subprocess\nsubprocess.getoutput('id')\n",
    "import subprocess\nsubprocess.getstatusoutput('id')\n",
    "import subprocess\nsubprocess.run(['id'])\n",
    "import subprocess\n_r = subprocess.run\n_r(['id'])\n",
    "import subprocess\nf = getattr(subprocess, 'x', subprocess.Popen)\n",
    "import subprocess\ngetattr(subprocess, 'run')(['id'])\n",
    "import os\nn = 'system'\ngetattr(os, n)('id')\n",
    "import os\nos.system('id')\n",
    "import os\nos.execvp('id', ['id'])\n",
    "import os\n_e = os.execv\n",
    "import webbrowser\nwebbrowser.open('http://x')\n",
    "__import__('webbrowser').open('http://x')\n",
    "import importlib\nimportlib.import_module('subprocess').run(['id'])\n",
    "from webbrowser import open as o\n",
    "import pty\n",
    "import multiprocessing\n",
    "import asyncio\n",
    "from asyncio import create_subprocess_exec\n",
    "import concurrent.futures\n",
    "import subprocess as sp\nsp.run(['id'])\n",
    "from subprocess import run\nrun(['id'])\n",
    "from subprocess import getoutput\n",
    "from os import system\n",
    "from os import *\n",
]


@pytest.mark.parametrize("src", EVASIONS)
def test_checker_catches_evasion(src):
    """Mutation proof: each evasion, as a module of the CLI, is reported."""
    found, _ = problems("scratch.py", src)
    assert found, src


@pytest.mark.parametrize(
    "src",
    [
        "import subprocess\nsubprocess.run(['id'], cwd='/')\n",
        "import subprocess\ndef k(p: subprocess.Popen) -> subprocess.Popen: return p\n",
        "import subprocess\nx: subprocess.Popen | None = None\n",
        "import subprocess\nr = subprocess.PIPE\ne = subprocess.TimeoutExpired\n",
        "import os\nf = getattr(os, 'O_NOFOLLOW', 0)\n",
    ],
)
def test_checker_accepts_safe_code(src):
    assert problems("scratch.py", src) == ([], set())


def test_checker_flags_stale_exception():
    src = "import subprocess\ndef run_headless():\n    subprocess.Popen(['x'], cwd='/')\n"
    allowed = {("cli.py", "run_headless"): "stale on purpose"}
    found, seen = problems("cli.py", src, no_cwd_ok=allowed)
    assert seen == {("cli.py", "run_headless")}
    assert found and "remove the NO_CWD_OK entry" in found[0]


def _calls():
    """(file, enclosing function, Call node) for every call in the CLI."""
    for f in sorted(CLI.glob("*.py")):
        for node, fn, _parent in _visit(ast.parse(f.read_text()), "<module>", None):
            if isinstance(node, ast.Call):
                yield f.name, fn, node


def test_named_cwd_is_root_outside_docker_py():
    """Every literal `cwd=` that a caller passes is `/` (docker.py forwards its own)."""
    bad = []
    for fname, fn, call in _calls():
        for k in call.keywords:
            if k.arg != "cwd" or fname == "docker.py":
                continue
            if not (isinstance(k.value, ast.Constant) and k.value.value == "/"):
                bad.append(f"{fname}:{call.lineno} {fn}: cwd={ast.unparse(k.value)}")
    assert bad == []


def test_stack_run_changes_to_stack_dir_before_exec():
    src = (CLI / "stack.py").read_text()
    body = src[src.index("def run(") : src.index("# ----", src.index("def run("))]
    assert body.index("os.chdir(stack.dir)") < body.index("os.execvpe(")


@pytest.mark.parametrize("capture", [True, False])
def test_docker_run_default_cwd_is_root(tmp_path, monkeypatch, capture):
    monkeypatch.chdir(tmp_path)
    if capture:
        r = docker.run(["/bin/pwd"])
        assert r.stdout.strip() == "/"
    else:
        out = tmp_path / "pwd.txt"
        docker.run(["/bin/sh", "-c", f'pwd > "{out}"'], capture=False)
        assert out.read_text().strip() == "/"


def test_docker_run_passes_named_cwd(tmp_path):
    assert docker.run(["/bin/pwd"], cwd=tmp_path).stdout.strip() == str(tmp_path.resolve())


def test_host_git_env(monkeypatch):
    for k in boxmod.GIT_REPO_ENV:
        monkeypatch.setenv(k, "/planted")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/owner/choice")
    env = boxmod.host_git_env()
    assert not set(boxmod.GIT_REPO_ENV) & set(env)
    assert env["GIT_CEILING_DIRECTORIES"] == "/"
    assert env["GIT_CONFIG_GLOBAL"] == "/owner/choice"  # the owner's own setting stays


def test_host_git_call(monkeypatch, tmp_path):
    seen = {}

    def fake(argv, **kw):
        seen.update(kw, argv=argv)
        return subprocess.CompletedProcess(argv, 0, "Name\n", "")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / ".git"))
    monkeypatch.setattr(docker, "run", fake)
    assert boxmod.host_git("user.name") == "Name"
    assert seen["argv"] == ["git", "config", "--global", "--get", "user.name"]
    assert seen["cwd"] == "/" and "GIT_DIR" not in seen["env"]


@pytest.fixture
def git_home(tmp_path, monkeypatch):
    """A private global config with user.name; no system or XDG config."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text("[user]\n\tname = probe-name\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    for k in boxmod.GIT_REPO_ENV:
        monkeypatch.delenv(k, raising=False)
    return tmp_path


def _bad_repo(d: Path) -> Path:
    g = d / ".git"
    (g / "objects").mkdir(parents=True)
    (g / "refs").mkdir()
    (g / "HEAD").write_text("ref: refs/heads/main\n")
    (g / "config").write_text("[core\nbroken = = =\n")  # git cannot parse it
    return g


def _plain_git(cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "config", "--global", "--get", "user.name"], cwd=cwd,
                          capture_output=True, text=True)  # fmt: skip


def test_real_git_planted_gitdir_file(git_home, monkeypatch):
    """A `.git` FILE with `gitdir:` points git at any path (ground truth, P9)."""
    mount = git_home / "mount"
    (mount / "sub").mkdir(parents=True)
    (mount / ".git").write_text(f"gitdir: {git_home / 'elsewhere'}\n")
    assert _plain_git(mount / "sub").returncode == 128  # control: the gap is real here
    monkeypatch.chdir(mount / "sub")
    assert boxmod.host_git("user.name") == "probe-name"


def test_real_git_unparsable_planted_config(git_home, monkeypatch):
    mount = git_home / "mount"
    _bad_repo(mount)
    assert _plain_git(mount).returncode == 128  # control
    monkeypatch.chdir(mount)
    assert boxmod.host_git("user.name") == "probe-name"


def test_real_git_inherited_git_dir(git_home, monkeypatch):
    """GIT_DIR into a mount: git reads that config also from `/`."""
    g = _bad_repo(git_home / "mount")
    monkeypatch.setenv("GIT_DIR", str(g))
    r = subprocess.run(["git", "config", "--global", "--get", "user.name"], cwd="/",
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 128  # control: cwd "/" alone is not enough
    assert boxmod.host_git("user.name") == "probe-name"


@pytest.mark.parametrize("var", ["AGENTBOX_CONFIG_HOME", "AGENTBOX_STATE_HOME"])
def test_relative_homes_become_absolute(tmp_path, monkeypatch, var):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(var, "rel/home")
    got = paths.config_home() if var == "AGENTBOX_CONFIG_HOME" else paths.state_home()
    assert got.is_absolute() and got == Path(os.getcwd()) / "rel" / "home"


def test_relative_repo_root_becomes_absolute(monkeypatch):
    repo = Path(__file__).resolve().parents[2]
    monkeypatch.chdir(repo.parent)
    monkeypatch.setenv("AGENTBOX_REPO", repo.name)
    assert paths.repo_root() == repo
