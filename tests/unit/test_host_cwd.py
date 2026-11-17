"""Host processes run with the working directory `/` (PLAN §2.3).

A session usually starts in a `rw` mount, a folder the agent can write. Host
git there finds a planted `.git`; `docker compose` reads a planted `.env`.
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
SPAWN = {"run", "Popen", "call", "check_call", "check_output"}
OS_SPAWN = {"system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp"}
# (file, function) -> why the call may name no cwd. Keep this list short.
NO_CWD_OK = {
    # The owner's command runs in the stack directory: os.chdir(stack.dir) first (§2.11).
    ("stack.py", "run"): "os.chdir to the stack directory",
    # Open gap (PLAN §2.3): owned by another change; absolute -f and -p.
    ("cli.py", "run_headless"): "docker compose exec with absolute -f",
}


def _visit(fname: str, node, fn: str):
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        fn = node.name
    if isinstance(node, ast.Call):
        yield fname, fn, node
    for child in ast.iter_child_nodes(node):
        yield from _visit(fname, child, fn)


def _calls():
    """(file, enclosing function, Call node) for every call in the CLI."""
    for f in sorted(CLI.glob("*.py")):
        yield from _visit(f.name, ast.parse(f.read_text(), filename=str(f)), "<module>")


def _dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def test_no_aliased_subprocess_import():
    """The AST check below matches `subprocess.<fn>`: an alias would hide a call."""
    for f in sorted(CLI.glob("*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module in ("subprocess", "os", "pty"):
                names = {a.name for a in node.names}
                assert not names & (SPAWN | OS_SPAWN | {"execv", "execvp", "execvpe"}), f.name
            if isinstance(node, ast.Import):
                for a in node.names:
                    assert not (a.name == "subprocess" and a.asname), f.name
                    assert a.name not in ("pty", "multiprocessing", "asyncio"), (
                        f"{f.name}: {a.name}"
                    )


def test_every_process_call_names_cwd():
    """A new host process call must name `cwd` (or go through docker.run, whose
    default is `/`). Fails on a call site that inherits the caller's cwd."""
    missing, seen_ok = [], set()
    for fname, fn, call in _calls():
        name = _dotted(call.func)
        head, _, tail = name.rpartition(".")
        spawn = (head.endswith("subprocess") and tail in SPAWN) or (
            head == "os" and (tail.startswith(("exec", "spawn")) or tail in OS_SPAWN)
        )
        if not spawn:
            continue
        if (fname, fn) in NO_CWD_OK:
            seen_ok.add((fname, fn))
            continue
        if not any(k.arg == "cwd" for k in call.keywords) or tail.startswith(("exec", "spawn")):
            missing.append(f"{fname}:{call.lineno} {fn}: {name}")
    assert missing == []
    assert seen_ok == set(NO_CWD_OK), "an allowed exception has no call: remove it"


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
