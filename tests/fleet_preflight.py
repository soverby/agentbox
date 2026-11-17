#!/usr/bin/env python3
"""Fleet preflight gate (ticket containerized-023): before a merge to `main`,
prove that the branch code still loads every deployed profile, job and
LaunchAgent command line.

One child Python per repo (base, branch), so the two code versions never mix
in one process. Each child runs as production does:

(a) Interpreter: the one in the shebang of the `agentbox` launcher on PATH
    (only the first line of the file is read; the launcher never runs), or
    `--python PATH`. The gate prints which one it uses. Without a usable
    shebang it falls back to its own interpreter and says so (then
    `host_code_paths` can differ from production).
(b) Code: `python -I -B`; the child puts `<repo>/cli` first on `sys.path`
    (not PYTHONPATH, which would also land in `host_code_paths`) and checks
    that `agentbox` was imported from that repo. That interpreter can have an
    editable install of `main`: if the import came from elsewhere, the gate
    stops with exit 2.
(c) Repo identity: after the merge the branch code runs from the base
    location, so in the branch child `profile.agentbox_repos` returns the
    base repo's real path.

What the child runs, with the real code:
- every `<config>/profiles/*.toml` (not `retired/`, not a `.bak` file):
  `box.load` (host checks, symlink checks), `mcpgw.check`, `router.check`,
  and the pure renders of the Compose document and the squid files
  (placeholder image names; subnet index from `<state>/<profile>/subnet`,
  else 1);
- every `<state>/<profile>/schedules/*/job.json`: what `schedule.fire` does
  before a run: `load_job`, `job_kind`, and `cli.sched_preflight` with
  `job_code_paths`;
- every `com.agentbox.*.plist` in the LaunchAgents dir (read by the parent
  with `plistlib`): `cli.build_parser().parse_args(ProgramArguments[1:])`,
  parse only, never dispatched.

Read-only, enforced in the child before any agentbox import: `open` in a
write mode, `os.open` with a write flag, `os.mkdir/chmod/replace/unlink/...`
and `subprocess` raise; `paths.state_dir` always runs as `create=False`; the
secret fetcher returns a placeholder and `secretstore.get/exists/_run`
raise, so no secret backend (Keychain, op, env store) is read and no Docker
command runs. Stdlib only.

Usage: python3 tests/fleet_preflight.py --base-repo MAIN --branch-repo BRANCH
           [--config-home DIR] [--state-home DIR] [--launchagents-dir DIR]
           [--python PATH] [--json OUT]
Result per item: SAME, CHANGED (render differs; the files are listed),
FIXED (fails on base, loads on branch), REGRESSION (loads on base, fails on
branch), BROKEN (fails on both). Exit 1 on any REGRESSION, 0 otherwise, 2 on
a gate error.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

# The child gets one JSON request on stdin and prints one JSON document.
CHILD = r"""
import builtins, contextlib, hashlib, io, json, os, subprocess, sys
from pathlib import Path

req = json.loads(sys.stdin.read())
REPO = os.path.realpath(req["repo"])
sys.path.insert(0, os.path.join(REPO, "cli"))
cfg_home, state_home = Path(req["config_home"]), Path(req["state_home"])


class ReadOnly(Exception):
    pass


def refuse(what):
    def f(*a, **k):
        raise ReadOnly(f"preflight is read-only: {what} refused")
    return f


_open = builtins.open


def ro_open(file, mode="r", *a, **k):
    if any(c in mode for c in "wax+"):
        raise ReadOnly(f"preflight is read-only: open({str(file)!r}, {mode!r}) refused")
    return _open(file, mode, *a, **k)


_os_open = os.open
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def ro_os_open(path, flags, *a, **k):
    if flags & WRITE_FLAGS:
        raise ReadOnly(f"preflight is read-only: os.open({str(path)!r}) for writing refused")
    return _os_open(path, flags, *a, **k)


builtins.open = io.open = ro_open
os.open = ro_os_open
for _n in ("mkdir", "makedirs", "chmod", "chown", "lchown", "replace", "rename", "remove",
           "unlink", "rmdir", "removedirs", "symlink", "link", "truncate", "utime", "mkfifo",
           "system", "execv", "execve", "posix_spawn", "fork"):
    if hasattr(os, _n):
        setattr(os, _n, refuse(f"os.{_n}"))
subprocess.Popen = refuse("subprocess")

import agentbox

PKG = os.path.join(REPO, "cli", "agentbox") + os.sep
if not os.path.realpath(agentbox.__file__).startswith(PKG):
    sys.stderr.write(f"agentbox imported from {agentbox.__file__}, not from {REPO}\n")
    sys.exit(3)

from agentbox import paths, secretstore
from agentbox import profile as profmod

_state_dir = paths.state_dir
paths.state_dir = lambda name, create=True: _state_dir(name, create=False)
if req.get("as_repo"):
    _as = (os.path.realpath(req["as_repo"]),)
    profmod.agentbox_repos = lambda: _as
PLACEHOLDER = "preflight-placeholder-not-a-secret"
secretstore.fetcher = lambda cfg, profile: (lambda ref: PLACEHOLDER)
for _n in ("get", "exists", "set", "delete", "_run"):
    setattr(secretstore, _n, refuse(f"secretstore.{_n}"))

from agentbox import box as boxmod
from agentbox import cli, compose, mcpgw, network, router, schedule

IMAGES = ("agentbox/agent:preflight", "agentbox/egress:preflight",
          "agentbox/ollama-gate:preflight", "agentbox/mcp-gateway:preflight",
          "agentbox/router:preflight")


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def err(e):
    return f"{type(e).__name__}: {e}"


def subnet(name):
    f = state_home / name / network.SUBNET_FILE
    return int(f.read_text().strip()) if f.is_file() else 1


out = {"agentbox": os.path.realpath(agentbox.__file__), "python": sys.executable,
       "prefix": sys.prefix, "items": {}}
pdir = cfg_home / "profiles"
names = sorted(f.stem for f in pdir.glob("*.toml") if f.is_file() and ".bak" not in f.name) \
    if pdir.is_dir() else []
for name in names:
    key = f"profile:{name}"
    try:
        b = boxmod.load(name)
        mcpgw.check(b.profile)
        router.check(b.profile)
        ctx = boxmod.ctx_for(b, subnet(name), *IMAGES)
        files = boxmod.render_egress(b, ctx)
        ctx.egress_config_hash = compose.config_hash({"squid.conf": files["squid.conf"]})
        doc = compose.render(ctx)
        renders = {"compose.json": sha(json.dumps(doc, indent=1) + "\n")}
        renders.update({f"egress/{k}": sha(v) for k, v in sorted(files.items())})
        out["items"][key] = {"status": "ok", "renders": renders}
    except BaseException as e:
        out["items"][key] = {"status": "error", "error": err(e)}

jobs = sorted(state_home.glob("*/schedules/*/job.json")) if state_home.is_dir() else []
for jf in jobs:
    pname, jname = jf.parts[-4], jf.parts[-2]
    key = f"job:{pname}/{jname}"
    try:  # what schedule.fire does before a run
        job = schedule.load_job(pname, jname)
        kind = schedule.job_kind(job)
        agent = job["agent"] if kind == "agent" else None
        msg, warns = cli.sched_preflight(pname, agent, job.get("model"),
                                         schedule.job_code_paths(job))
        if msg is not None:
            raise ValueError(msg)
        out["items"][key] = {"status": "ok", "renders": {"warnings": sha(json.dumps(warns))}}
    except BaseException as e:
        out["items"][key] = {"status": "error", "error": err(e)}

for label, argv in sorted(req.get("launchd", {}).items()):
    key = f"launchd:{label}"
    try:
        if isinstance(argv, dict):
            raise ValueError(argv["error"])
        args = list(argv[1:])
        if args[:2] == ["-m", "agentbox.cli"]:
            args = args[2:]
        if "--" in args:
            args = args[: args.index("--")]
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf), contextlib.redirect_stdout(buf):
                ns = cli.build_parser().parse_args(args)
        except SystemExit as e:
            raise ValueError(f"argument parser refused it (exit {e.code}): "
                             + " ".join(buf.getvalue().split())[-300:]) from None
        func = getattr(ns, "func", None)
        parsed = {k: repr(v) for k, v in sorted(vars(ns).items()) if k != "func"}
        disp = json.dumps([getattr(func, "__name__", None), parsed])
        out["items"][key] = {"status": "ok", "renders": {"dispatch": sha(disp)}}
    except BaseException as e:
        out["items"][key] = {"status": "error", "error": err(e)}

sys.stdout.write(json.dumps(out))
"""

CHILD_TIMEOUT = 300
PLIST_GLOB = "com.agentbox.*.plist"
WORDS = ("SAME", "CHANGED", "FIXED", "REGRESSION", "BROKEN")


class GateError(Exception):
    pass


def find_python(explicit: str | None) -> tuple[str, str]:
    """(interpreter, why). Reads only the first line of the launcher."""
    if explicit:
        if not (os.path.isabs(explicit) and os.access(explicit, os.X_OK)):
            raise GateError(f"--python {explicit} is not an absolute executable path")
        return explicit, "from --python"
    launcher = shutil.which("agentbox")
    if launcher:
        try:
            with open(launcher, "rb") as f:
                first = f.readline(4096)
        except OSError:
            first = b""
        if first.startswith(b"#!"):
            parts = first[2:].decode("utf-8", "replace").split()
            if (parts and os.path.isabs(parts[0]) and os.path.basename(parts[0]) != "env"
                    and os.access(parts[0], os.X_OK)):  # fmt: skip
                return parts[0], f"from the shebang of {launcher}"
    return sys.executable, (
        "FALLBACK to the gate's own interpreter: no `agentbox` launcher with a usable "
        "shebang on PATH; host_code_paths may differ from production"
    )


def read_launchd(d: Path | None) -> dict:
    """{label: ProgramArguments or {"error": text}}; plistlib read only."""
    if d is None or not d.is_dir():
        return {}
    out: dict = {}
    for f in sorted(d.glob(PLIST_GLOB)):
        label = f.name[: -len(".plist")]
        try:
            with f.open("rb") as fh:
                data = plistlib.load(fh)
            argv = data["ProgramArguments"]
            if not (isinstance(argv, list) and argv and all(isinstance(x, str) for x in argv)):
                raise ValueError("ProgramArguments is not a list of strings")
            out[label] = argv
        except Exception as e:  # noqa: BLE001 - reported per item
            out[label] = {"error": f"{type(e).__name__}: {e}"}
    return out


def child_env(config_home: Path, state_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AGENTBOX_", "PYTHON"))}  # fmt: skip
    env.update({"AGENTBOX_CONFIG_HOME": str(config_home), "AGENTBOX_STATE_HOME": str(state_home)})
    return env


def run_child(python: str, repo: Path, as_repo: Path | None, config_home: Path,
              state_home: Path, launchd: dict) -> dict:  # fmt: skip
    pkg = repo / "cli" / "agentbox"
    if not (pkg / "__init__.py").is_file():
        raise GateError(f"{repo} has no cli/agentbox package")
    req = {"repo": str(repo), "as_repo": str(as_repo) if as_repo else None,
           "config_home": str(config_home), "state_home": str(state_home),
           "launchd": launchd}  # fmt: skip
    try:
        r = subprocess.run([python, "-I", "-B", "-c", CHILD], input=json.dumps(req),
                           capture_output=True, text=True, cwd="/",
                           env=child_env(config_home, state_home),
                           timeout=CHILD_TIMEOUT)  # fmt: skip
    except subprocess.TimeoutExpired:
        raise GateError(f"the child for {repo} did not finish in {CHILD_TIMEOUT} s") from None
    except OSError as e:
        raise GateError(f"cannot start {python}: {e}") from None
    if r.returncode != 0:
        raise GateError(f"the child for {repo} failed (rc {r.returncode}): {r.stderr[-800:]}")
    try:
        data = json.loads(r.stdout)
    except ValueError:
        raise GateError(f"the child for {repo} printed no JSON: {r.stdout[-300:]}") from None
    if Path(data.get("agentbox", "")).parent != pkg.resolve():
        raise GateError(f"the child for {repo} imported agentbox from {data.get('agentbox')}")
    return data


def compare(base: dict, branch: dict) -> list[dict]:
    rows = []
    for key in sorted(set(base) | set(branch)):
        a = base.get(key, {"status": "error", "error": "not seen by base"})
        z = branch.get(key, {"status": "error", "error": "not seen by branch"})
        row = {"item": key, "base": a, "branch": z}
        if a["status"] == "ok" and z["status"] != "ok":
            row["result"], row["detail"] = "REGRESSION", z["error"]
        elif a["status"] != "ok" and z["status"] == "ok":
            row["result"], row["detail"] = "FIXED", a["error"]
        elif a["status"] != "ok":
            row["result"] = "BROKEN"
            row["detail"] = (a["error"] if a["error"] == z["error"]
                             else f"base: {a['error']} | branch: {z['error']}")  # fmt: skip
        else:
            ra, rz = a["renders"], z["renders"]
            diff = sorted(f for f in set(ra) | set(rz) if ra.get(f) != rz.get(f))
            row["result"] = "CHANGED" if diff else "SAME"
            row["detail"] = ", ".join(diff) if diff else "ok"
        rows.append(row)
    return rows


def one_line(s: str, n: int = 400) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def inside(p: Path, root: Path) -> bool:
    p, root = p.resolve(), root.resolve()
    return p == root or root in p.parents


def main(argv: list[str] | None = None) -> int:
    home = Path.home()
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base-repo", required=True, type=Path)
    ap.add_argument("--branch-repo", required=True, type=Path)
    ap.add_argument("--config-home", type=Path, default=home / ".config" / "agentbox")
    ap.add_argument("--state-home", type=Path, default=home / ".local" / "state" / "agentbox")
    ap.add_argument("--launchagents-dir", type=Path, default=home / "Library" / "LaunchAgents")
    ap.add_argument("--python", help="interpreter for the children (default: launcher shebang)")
    ap.add_argument("--json", type=Path, help="write the full report here (not in a home)")
    a = ap.parse_args(argv)
    homes = (a.config_home, a.state_home, a.launchagents_dir)
    try:
        if a.json and any(inside(a.json, h) for h in homes):
            raise GateError(f"--json {a.json} is inside a home; the gate writes nothing there")
        if not a.config_home.is_dir():
            raise GateError(f"config home {a.config_home} is not a directory")
        python, why = find_python(a.python)
        print(f"interpreter: {python} ({why})")
        launchd = read_launchd(a.launchagents_dir)
        if not a.launchagents_dir.is_dir():
            print(f"note: no LaunchAgents dir {a.launchagents_dir}; command lines not checked")
        base_repo, branch_repo = a.base_repo.resolve(), a.branch_repo.resolve()
        base = run_child(python, base_repo, None, a.config_home, a.state_home, launchd)
        branch = run_child(python, branch_repo, base_repo, a.config_home, a.state_home, launchd)
    except GateError as e:
        print(f"fleet_preflight: gate error: {e}", file=sys.stderr)
        return 2
    rows = compare(base["items"], branch["items"])
    for r in rows:
        print(f"{r['result']} {r['item']}: {one_line(r['detail'])}")
    counts = {w: sum(r["result"] == w for r in rows) for w in WORDS}
    print("summary: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    if a.json:
        report = {"base_repo": str(a.base_repo), "branch_repo": str(a.branch_repo),
                  "python": python, "prefix": base["prefix"], "rows": rows}  # fmt: skip
        a.json.write_text(json.dumps(report, indent=1) + "\n")
    return 1 if counts["REGRESSION"] else 0


if __name__ == "__main__":
    sys.exit(main())
