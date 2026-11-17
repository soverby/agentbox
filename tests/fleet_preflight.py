#!/usr/bin/env python3
"""Fleet preflight gate (ticket containerized-023): before a merge to `main`,
prove that the branch code still loads every deployed profile and job.

For each repo (base, branch) a child Python runs with PYTHONPATH=<repo>/cli,
so the two code versions never mix in one process. The child, for every
`<config>/profiles/*.toml` (not `retired/`, not a `.bak` file):
`load_profile(host_checks=True)`, `mountstate.symlink_problems`,
`mcpgw.check`, `router.check`, and the pure renders of the Compose document
and the squid files (placeholder image names; the subnet index from
`<state>/<profile>/subnet`, else 1). For every
`<state>/<profile>/schedules/*/job.json`: parse, `schedule.job_kind`, and
`code_mount_problem` with `schedule.job_code_paths`.

Read-only: no `paths.state_dir(create=True)`, no `box.load`, no secret
backend, no Docker, nothing written under the two homes. Stdlib only.

Usage: python3 tests/fleet_preflight.py --base-repo MAIN --branch-repo BRANCH
           [--config-home DIR] [--state-home DIR] [--json OUT]
Result per item: SAME, CHANGED (render differs; the files are listed),
FIXED (fails on base, loads on branch), REGRESSION (loads on base, fails on
branch). Exit 1 on any REGRESSION, 0 otherwise, 2 on a gate error.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

# The child runs inside one repo's code. It prints one JSON document.
CHILD = r"""
import hashlib, json, os, sys
from pathlib import Path

cfg_home, state_home = Path(sys.argv[1]), Path(sys.argv[2])
import agentbox
from agentbox import box as boxmod
from agentbox import compose, mcpgw, mountstate, network, paths, router, schedule
from agentbox.profile import code_mount_problem, load_profile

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


out = {"agentbox": str(Path(agentbox.__file__).resolve()), "items": {}}
try:
    cfg = paths.load_config()
    cfg_error = None
except Exception as e:
    cfg, cfg_error = None, "config: " + err(e)

profiles = {}
pdir = cfg_home / "profiles"
names = sorted(f.stem for f in pdir.glob("*.toml") if f.is_file() and ".bak" not in f.name) \
    if pdir.is_dir() else []
for name in names:
    key = f"profile:{name}"
    if cfg_error:
        out["items"][key] = {"status": "error", "error": cfg_error}
        continue
    try:
        prof = load_profile(pdir / f"{name}.toml", name, host_checks=True)
        problems = mountstate.symlink_problems(prof)
        if problems:
            raise ValueError("; ".join(problems))
        mcpgw.check(prof)
        router.check(prof)
        b = boxmod.Box(name, prof, state_home / name, cfg)
        ctx = boxmod.ctx_for(b, subnet(name), *IMAGES)
        files = boxmod.render_egress(b, ctx)
        ctx.egress_config_hash = compose.config_hash({"squid.conf": files["squid.conf"]})
        doc = compose.render(ctx)
        renders = {"compose.json": sha(json.dumps(doc, indent=1) + "\n")}
        renders.update({f"egress/{k}": sha(v) for k, v in sorted(files.items())})
        profiles[name] = prof
        out["items"][key] = {"status": "ok", "renders": renders}
    except Exception as e:
        out["items"][key] = {"status": "error", "error": err(e)}

jobs = sorted(state_home.glob("*/schedules/*/job.json")) if state_home.is_dir() else []
for jf in jobs:
    pname, jname = jf.parts[-4], jf.parts[-2]
    key = f"job:{pname}/{jname}"
    try:
        job = json.loads(jf.read_text())
        if not isinstance(job, dict):
            raise ValueError("job.json is not an object")
        schedule.job_kind(job)
        if job.get("profile") != pname or job.get("name") != jname:
            raise ValueError(f"job.json names {job.get('profile')}/{job.get('name')}")
        if pname not in profiles:
            why = out["items"].get(f"profile:{pname}", {}).get("error", "no profile file")
            raise ValueError(f"profile {pname} did not load: {why}")
        msg = code_mount_problem(profiles[pname], schedule.job_code_paths(job))
        if msg:
            raise ValueError(msg)
        out["items"][key] = {"status": "ok", "renders": {}}
    except Exception as e:
        out["items"][key] = {"status": "error", "error": err(e)}

json.dump(out, sys.stdout)
"""

CHILD_TIMEOUT = 300


class GateError(Exception):
    pass


def child_env(repo: Path, config_home: Path, state_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AGENTBOX_", "PYTHON"))}  # fmt: skip
    env.update({
        "PYTHONPATH": str(repo / "cli"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "AGENTBOX_CONFIG_HOME": str(config_home),
        "AGENTBOX_STATE_HOME": str(state_home),
    })  # fmt: skip
    return env


def run_child(repo: Path, config_home: Path, state_home: Path) -> dict:
    pkg = repo / "cli" / "agentbox"
    if not (pkg / "__init__.py").is_file():
        raise GateError(f"{repo} has no cli/agentbox package")
    argv = [sys.executable, "-B", "-s", "-c", CHILD, str(config_home), str(state_home)]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, cwd="/",
                           env=child_env(repo, config_home, state_home),
                           timeout=CHILD_TIMEOUT)  # fmt: skip
    except subprocess.TimeoutExpired:
        raise GateError(f"the child for {repo} did not finish in {CHILD_TIMEOUT} s") from None
    if r.returncode != 0:
        raise GateError(f"the child for {repo} failed (rc {r.returncode}): {r.stderr[-800:]}")
    try:
        data = json.loads(r.stdout)
    except ValueError:
        raise GateError(f"the child for {repo} printed no JSON: {r.stdout[-300:]}") from None
    if Path(data.get("agentbox", "")).parent != pkg.resolve():
        raise GateError(f"the child for {repo} imported agentbox from {data.get('agentbox')}")
    return data["items"]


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
            same = a["error"] == z["error"]
            row["result"] = "SAME" if same else "CHANGED"
            row["detail"] = (f"fails on both: {z['error']}" if same
                             else f"error text: {a['error']} -> {z['error']}")  # fmt: skip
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
    ap.add_argument("--json", type=Path, help="write the full report here (not in a home)")
    a = ap.parse_args(argv)
    try:
        if a.json and any(inside(a.json, h) for h in (a.config_home, a.state_home)):
            raise GateError(f"--json {a.json} is inside a home; the gate writes nothing there")
        if not a.config_home.is_dir():
            raise GateError(f"config home {a.config_home} is not a directory")
        base = run_child(a.base_repo.resolve(), a.config_home, a.state_home)
        branch = run_child(a.branch_repo.resolve(), a.config_home, a.state_home)
    except GateError as e:
        print(f"fleet_preflight: gate error: {e}", file=sys.stderr)
        return 2
    rows = compare(base, branch)
    for r in rows:
        print(f"{r['result']} {r['item']}: {one_line(r['detail'])}")
    counts = {w: sum(r["result"] == w for r in rows) for w in
              ("SAME", "CHANGED", "FIXED", "REGRESSION")}  # fmt: skip
    print("summary: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    if a.json:
        report = {"base_repo": str(a.base_repo), "branch_repo": str(a.branch_repo), "rows": rows}
        a.json.write_text(json.dumps(report, indent=1) + "\n")
    return 1 if counts["REGRESSION"] else 0


if __name__ == "__main__":
    sys.exit(main())
