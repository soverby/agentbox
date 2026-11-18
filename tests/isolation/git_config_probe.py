#!/usr/bin/env python3
"""Probe P9b (findings F3 and F8; tickets containerized-015, containerized-020):
what real git reads, as ground truth for the hostscan unit tests.

Part 1 (F3): crafted `.git/config` texts. In a container, `git config --list
--show-origin` lists the keys git sees (it reads config and runs nothing). On
the host, the same text goes through `hostscan.parse_git_config_ex`. One line
per case: SEEN_BY_GIT_ONLY (git sees a key that hostscan misses), SEEN_BY_HOSTSCAN_ONLY,
SAME, or GIT_ERROR.

Part 1b (F3): repository layouts that hostscan does not scan: a bare
repository in a subdirectory of the mount, the mount root as a bare
repository, and a submodule git dir (`.git/modules/<n>/config`). git runs
`git config --list --show-origin` and `git rev-parse --git-dir` from inside
the directory a user would work in. On the host, `hostscan.snapshot` scans the
same tree as a rw mount. A case is SEEN_BY_GIT_ONLY when git reads a risky
key (by `hostscan.risky_key`) that the snapshot does not record.

Part 2 (F8): a folder with a planted `.git`. `GIT_TRACE=1 GIT_TRACE_SETUP=1
git config --global --get user.name` (the call `box.host_git` makes) and
`git rev-parse --git-dir`, first with the planted folder as the working
directory, then with `/`. One line per variant: CWD_MATTERS or SAME, with the
exit codes, the git dir git found, and the planted paths that git names.

Safety: an image that is already local, by its exact tag (`--pull never`; no
build, pull or tag). The container has no network, uid 1000, no capabilities,
no-new-privileges, a read-only root, a tmpfs work dir, and one read-only bind
mount: a temp dir with the case files. Only `git config --list/--get` and
`git rev-parse --git-dir` run: no command that can run a hook, filter, pager,
alias or fsmonitor. Every command value in the cases is `/x`, which does not
exist.

Usage: python3 tests/isolation/git_config_probe.py [--image agentbox/agent:<hash>]
                                                   [--json OUT]
Exit 0: the probe ran (findings are data, not a failure). Exit 2: Docker or
the image is not available, or the probe itself failed.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cli"))

from agentbox import hostscan  # noqa: E402

REPO = "agentbox/agent"
HASH_TAG = re.compile(r"[0-9a-f]{12}")
GITDIR = {"HEAD": "ref: refs/heads/main\n"}  # plus objects/ and refs/ dirs

# Part 1: name -> {file under .git: text}. hostscan reads only .git/config.
PARSE_CASES: dict[str, dict[str, str]] = {
    "comment_backslash": {"config": "[core]\n\tbare = false\n\t# a note \\\n\tfsmonitor = /x\n"},
    "value_comment_backslash": {
        "config": "[core]\n\tbare = false\n\tx = y ; c \\\n\tfsmonitor = /x\n"
    },
    "config_worktree": {
        "config": "[core]\n\trepositoryformatversion = 1\n\tbare = false\n"
        "[extensions]\n\tworktreeConfig = true\n",
        "config.worktree": "[core]\n\tfsmonitor = /x\n",
    },
    "config_worktree_v0": {
        "config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
        "[extensions]\n\tworktreeConfig = true\n",
        "config.worktree": "[core]\n\tfsmonitor = /x\n",
    },
    # control: a backslash at the end of a value continues it for both
    "control_value_continuation": {"config": "[core]\n\tbare = false\n\tfsmonitor = /x\\\ny\n"},
}

# Part 1b: name -> (files relative to the mount root, a value None makes a
# dir; the dir git runs in, relative to the mount root).
BARE = {
    "HEAD": "ref: refs/heads/main\n",
    "objects/": None,
    "refs/": None,
    "config": "[core]\n\trepositoryformatversion = 0\n\tbare = true\n\tpager = /x\n",
}
SCAN_CASES: dict[str, tuple[dict[str, str | None], str]] = {
    "bare_subdir": ({f"b.git/{k}": v for k, v in BARE.items()}, "b.git"),
    "bare_mount_root": (dict(BARE), "."),
    "module_config": ({
        ".git/HEAD": "ref: refs/heads/main\n", ".git/objects/": None, ".git/refs/": None,
        ".git/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        ".git/modules/sub/HEAD": "ref: refs/heads/main\n", ".git/modules/sub/objects/": None,
        ".git/modules/sub/refs/": None,
        ".git/modules/sub/config": "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                                   "\tworktree = ../../../sub\n\tfsmonitor = /x\n",
        "sub/.git": "gitdir: ../.git/modules/sub\n",
    }, "sub"),
}  # fmt: skip

# Part 2: name -> files relative to the variant dir (".git/..." or other).
# A value None makes a directory.
F8_CASES: dict[str, dict[str, str | None]] = {
    "bad_version": {".git/config": "[core]\n\trepositoryformatversion = 99\n"},
    "gitdir_file": {
        ".git": "gitdir: /work/f8/gitdir_file-target\n",
        "@target": "[core]\n\trepositoryformatversion = 0\n",
    },
    "include_path": {
        ".git/config": "[core]\n\trepositoryformatversion = 0\n"
        "[include]\n\tpath = /work/f8/include_path-inc.cfg\n",
        "@inc": "[[[ not a config line\n",
    },
    "broken_config": {".git/config": "[core]\n\trepositoryformatversion = 0\n[[[ broken\n"},
}

RUN_SH = r"""
set -u
export HOME=/work/home GIT_CONFIG_NOSYSTEM=1 GIT_PAGER=cat PAGER=cat GIT_TERMINAL_PROMPT=0
mkdir -p "$HOME" /work/parse /work/f8 /work/scan
printf '[user]\n\tname = probe-user\n' > "$HOME/.gitconfig"
cp -R /cases/parse/. /work/parse/
cp -R /cases/scan/. /work/scan/
cp -R /cases/f8/. /work/f8/
run() {  # label dir cmd...
  label=$1; dir=$2; shift 2
  (cd "$dir" && "$@") >/work/out 2>/work/err
  rc=$?
  echo "@@BEGIN $label"
  echo "@@RC $rc"
  echo "@@OUT"; cat /work/out
  echo "@@ERR"; cat /work/err
  echo "@@END"
}
echo "@@GIT $(git --version)"
for c in /work/parse/*; do
  n=$(basename "$c")
  run "parse $n" "$c" git --no-pager config --list --show-origin
done
for c in /work/scan/*; do
  n=$(basename "$c")
  sub=$(cat "/cases/scan-run/$n")
  run "scan $n list" "$c/$sub" git --no-pager config --list --show-origin
  run "scan $n git-dir" "$c/$sub" git --no-pager rev-parse --git-dir
done
for c in /work/f8/*; do
  [ -d "$c" ] || continue
  n=$(basename "$c")
  case "$n" in *-target) continue;; esac
  run "f8 $n in-dir user.name" "$c" env GIT_TRACE=1 GIT_TRACE_SETUP=1 \
    git --no-pager config --global --get user.name
  run "f8 $n in-dir git-dir" "$c" git --no-pager rev-parse --git-dir
  run "f8 $n root user.name" / env GIT_TRACE=1 GIT_TRACE_SETUP=1 \
    git --no-pager config --global --get user.name
  run "f8 $n root git-dir" / git --no-pager rev-parse --git-dir
done
"""


class ProbeError(Exception):
    pass


def docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, cwd="/"
    )


def docker_ok() -> str | None:
    if shutil.which("docker") is None:
        return "no docker command on PATH"
    try:
        r = docker("info", "--format", "{{.ServerVersion}}", timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"docker info failed: {e}"
    if r.returncode != 0:
        return "docker daemon not reachable: " + (r.stderr.strip()[-200:] or f"rc {r.returncode}")
    return None


def pick_image(explicit: str | None) -> str:
    """An exact local tag: the given one, or the hash tag of agentbox/agent:latest."""
    if explicit:
        if docker("image", "inspect", explicit).returncode != 0:
            raise ProbeError(f"image {explicit} is not local (this probe never pulls)")
        return explicit
    r = docker("image", "ls", REPO, "--format", "{{.Tag}} {{.ID}}")
    if r.returncode != 0:
        raise ProbeError(f"docker image ls failed: {r.stderr.strip()[-200:]}")
    rows = [line.split() for line in r.stdout.splitlines() if len(line.split()) == 2]
    hashed = [(t, i) for t, i in rows if HASH_TAG.fullmatch(t)]
    if not hashed:
        raise ProbeError(f"no hash-tagged {REPO} image is local; pass --image")
    latest = {i for t, i in rows if t == "latest"}
    for t, i in hashed:
        if i in latest:
            return f"{REPO}:{t}"
    return f"{REPO}:{hashed[0][0]}"


def write_gitdir(d: Path, files: dict[str, str]) -> None:
    (d / "objects").mkdir(parents=True, exist_ok=True)
    (d / "refs").mkdir(exist_ok=True)
    for name, text in {**GITDIR, **files}.items():
        (d / name).write_text(text)


def write_tree(root: Path, files: dict[str, str | None]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        p = root / rel
        if text is None:
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)


def write_cases(base: Path) -> None:
    for name, files in PARSE_CASES.items():
        write_gitdir(base / "parse" / name / ".git", files)
    for name, (files, run_dir) in SCAN_CASES.items():
        write_tree(base / "scan" / name, files)
        (base / "scan-run").mkdir(exist_ok=True)
        (base / "scan-run" / name).write_text(run_dir + "\n")
    f8 = base / "f8"
    f8.mkdir()
    for name, files in F8_CASES.items():
        d = f8 / name
        d.mkdir()
        for rel, text in files.items():
            if rel == "@target":
                write_gitdir(f8 / f"{name}-target", {"config": text})
            elif rel == "@inc":
                (f8 / f"{name}-inc.cfg").write_text(text)
            elif rel == ".git":
                (d / ".git").write_text(text)
            elif rel.startswith(".git/"):
                write_gitdir(d / ".git", {rel[len(".git/") :]: text})
    (base / "run.sh").write_text(RUN_SH)
    for p in [base, *base.rglob("*")]:
        p.chmod(0o755 if p.is_dir() else 0o644)


def run_container(image: str, cases: Path) -> str:
    argv = [
        "run", "--rm", "--pull", "never", "--network", "none", "--user", "1000",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
        "--tmpfs", "/work:rw,size=16m,mode=1777", "-v", f"{cases}:/cases:ro",
        "--entrypoint", "sh", image, "/cases/run.sh",
    ]  # fmt: skip
    try:
        r = docker(*argv, timeout=180)
    except subprocess.TimeoutExpired:
        raise ProbeError("the probe container did not finish in 180 s") from None
    if r.returncode != 0:
        raise ProbeError(f"probe container failed (rc {r.returncode}): {r.stderr.strip()[-400:]}")
    return r.stdout


def parse_output(text: str) -> tuple[str, dict[str, dict]]:
    version, runs, cur, part = "", {}, None, None
    for line in text.splitlines():
        if line.startswith("@@GIT "):
            version = line[6:]
        elif line.startswith("@@BEGIN "):
            cur = runs[line[8:]] = {"rc": None, "out": [], "err": []}
        elif cur is None:
            continue
        elif line.startswith("@@RC "):
            cur["rc"] = int(line[5:])
        elif line == "@@OUT":
            part = "out"
        elif line == "@@ERR":
            part = "err"
        elif line == "@@END":
            cur, part = None, None
        elif part:
            cur[part].append(line)
    return version, runs


def git_pairs(out: list[str]) -> list[dict]:
    """`file:<origin>\\t<key>=<value>` lines from planted files only (not the
    probe's own global config in /work/home)."""
    pairs = []
    for line in out:
        origin, _, kv = line.partition("\t")
        if not origin.startswith("file:") or origin.startswith("file:/work/home/"):
            continue
        key, _, value = kv.partition("=")
        pairs.append({"origin": origin[len("file:") :], "key": key, "value": value})
    return pairs


def parse_results(runs: dict) -> list[dict]:
    res = []
    for name, files in PARSE_CASES.items():
        r = runs.get(f"parse {name}")
        hs_pairs, unparsed = hostscan.parse_git_config_ex(files["config"])
        hs_keys = sorted({k.lower() for k, _ in hs_pairs})
        if r is None or r["rc"] != 0:
            res.append({"case": name, "status": "GIT_ERROR", "git": r, "hostscan": hs_keys})
            continue
        gp = git_pairs(r["out"])
        git_keys = sorted({p["key"].lower() for p in gp})
        git_only = sorted({f"{p['key']}={p['value']} ({p['origin']})" for p in gp
                           if p["key"].lower() not in hs_keys})  # fmt: skip
        hs_only = sorted(set(hs_keys) - set(git_keys))
        status = "SEEN_BY_GIT_ONLY" if git_only else "SEEN_BY_HOSTSCAN_ONLY" if hs_only else "SAME"
        res.append({
            "case": name, "status": status, "git_keys": git_keys, "hostscan_keys": hs_keys,
            "hostscan_unparsed": unparsed, "git_only": git_only, "hostscan_only": hs_only,
        })  # fmt: skip
    return res


def scan_results(runs: dict) -> list[dict]:
    """Risky keys git reads in each layout against what hostscan.snapshot records."""
    from types import SimpleNamespace

    res = []
    for name, (files, run_dir) in SCAN_CASES.items():
        r = runs.get(f"scan {name} list")
        g = runs.get(f"scan {name} git-dir") or {"rc": None, "out": [], "err": []}
        with tempfile.TemporaryDirectory(prefix="git-config-probe-scan-") as t:
            write_tree(Path(t) / "m", files)
            mount = SimpleNamespace(mode="rw", host_real=str(Path(t) / "m"))
            snap = hostscan.snapshot(SimpleNamespace(mounts=[mount]))
        recorded = {m.group(1).split("#")[0].lower() for k in snap["items"]
                    if (m := re.search(r"\[([^\]]+)\]$", k))}  # fmt: skip
        if r is None or r["rc"] != 0:
            res.append({"case": name, "status": "GIT_ERROR", "git": r})
            continue
        gp = git_pairs(r["out"])
        risky = sorted({f"{p['key']}={p['value']} ({p['origin']})" for p in gp
                        if hostscan.risky_key(p["key"].lower(), p["value"])
                        and p["key"].lower() not in recorded})  # fmt: skip
        res.append({
            "case": name, "status": "SEEN_BY_GIT_ONLY" if risky else "SAME",
            "run_dir": run_dir, "git_dir": "\n".join(g["out"]) or "\n".join(g["err"])[-200:],
            "git_keys": sorted({p["key"] for p in gp}), "git_only": risky,
            "hostscan_items": sorted(snap["items"]), "hostscan_incomplete": snap["incomplete"],
        })  # fmt: skip
    return res


def _setup(err: list[str]) -> dict:
    out = {}
    for line in err:
        m = re.search(r"setup: (git_dir|worktree|cwd|prefix): (.*)$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _named(lines: list[str]) -> list[str]:
    """Planted files that git names in its messages (absolute or `.git/...`)."""
    pat = r"(/work/f8/[^\s'\"):]+|\.git/[^\s'\"):]+)"
    return sorted({m for line in lines for m in re.findall(pat, line)})


def f8_results(runs: dict) -> list[dict]:
    res = []
    for name in F8_CASES:
        rec: dict = {"case": name}
        for where in ("in-dir", "root"):
            u = runs.get(f"f8 {name} {where} user.name") or {"rc": None, "out": [], "err": []}
            g = runs.get(f"f8 {name} {where} git-dir") or {"rc": None, "out": [], "err": []}
            errs = [x for x in u["err"] if "trace: " not in x and "setup: " not in x]
            rec[where] = {
                "user_name_rc": u["rc"],
                "user_name": "\n".join(u["out"]),
                "setup": _setup(u["err"]),
                "errors": [term_safe(x) for x in errs],
                # what `config --global --get` read: the git dir it set up,
                # plus planted files named in its messages
                "named_by_get": _named(errs + [_setup(u["err"]).get("git_dir", "")]),
                "rev_parse_rc": g["rc"],
                "rev_parse": "\n".join(g["out"]) or "\n".join(g["err"])[-200:],
                "named_by_rev_parse": _named(g["out"] + g["err"]),
            }
        a, z = rec["in-dir"], rec["root"]

        def key(x: dict) -> tuple:
            return (x["user_name_rc"], x["user_name"], x["setup"].get("git_dir"), x["errors"])

        same = key(a) == key(z)
        rec["status"] = "SAME" if same else "CWD_MATTERS"
        res.append(rec)
    return res


def term_safe(s: str) -> str:
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "?", s)[:300]


def f8_line(r: dict) -> str:
    def side(x: dict) -> str:
        err = f" err={x['errors'][0]!r}" if x["errors"] else ""
        return (f"rc={x['user_name_rc']} user.name={x['user_name']!r} "
                f"git_dir={x['setup'].get('git_dir', '-')} "
                f"named={','.join(x['named_by_get']) or '-'}{err} "
                f"(rev-parse rc={x['rev_parse_rc']}: {x['rev_parse'][:80]!r})")  # fmt: skip

    return f"{r['status']} f8-{r['case']}: in-dir {side(r['in-dir'])} | cwd=/ {side(r['root'])}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--image", help=f"exact local tag (default: the hash tag of {REPO}:latest)")
    ap.add_argument("--json", help="write the results here (default: a temp file)")
    a = ap.parse_args(argv)
    why = docker_ok()
    if why:
        print(f"git_config_probe: Docker is not available: {why}", file=sys.stderr)
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="git-config-probe-"))
    try:
        image = pick_image(a.image)
        print(f"image: {image}")
        write_cases(tmp)
        version, runs = parse_output(run_container(image, tmp))
        print(f"container git: {version or 'unknown'}")
        parse = parse_results(runs)
        scan = scan_results(runs)
        f8 = f8_results(runs)
    except (ProbeError, OSError, subprocess.SubprocessError) as e:
        print(f"git_config_probe: {e}", file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for r in parse:
        if r["status"] == "GIT_ERROR":
            g = r.get("git") or {}
            print(f"GIT_ERROR {r['case']}: rc={g.get('rc')} {' '.join(g.get('err', []))[-200:]}")
            continue
        keys = r["git_only"] or r["hostscan_only"] or r["git_keys"]
        print(f"{r['status']} {r['case']}: {', '.join(keys)}")
    for r in scan:
        if r["status"] == "GIT_ERROR":
            g = r.get("git") or {}
            print(f"GIT_ERROR {r['case']}: rc={g.get('rc')} {' '.join(g.get('err', []))[-200:]}")
            continue
        keys = ", ".join(r["git_only"]) or "no risky key missed"
        print(f"{r['status']} {r['case']}: {keys} [git dir from {r['run_dir']}: {r['git_dir']}]")
    for r in f8:
        print(f8_line(r))
    out = Path(a.json) if a.json else Path(tempfile.gettempdir()) / "git_config_probe.json"
    out.write_text(json.dumps({"image": image, "git": version, "parse": parse, "scan": scan,
                               "f8": f8},
                              indent=1) + "\n")  # fmt: skip
    print(f"json: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
