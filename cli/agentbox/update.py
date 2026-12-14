"""`agentbox update` (PLAN §2.3, §6): look up current releases for the
versions.env pins; apply = write versions.env, rebuild, full doctor on a
scratch profile, and keep the previous `latest` tag when anything fails.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import docker, images, term

UA = {"User-Agent": "agentbox-update"}
LINE_RE = re.compile(r"([A-Z][A-Z0-9_]*)=(.*)")
FAILED = "(failed"  # prefix of a lookup value that could not be fetched
# Looked-up values come from the network: each must match its kind (P8).
VERSION_RE = re.compile(r"[0-9A-Za-z.+~:@-]{1,80}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,127}:[A-Za-z0-9._-]{1,128}@sha256:[0-9a-f]{64}")
# Python pins (PLAN §2.9): the line is `3.N`, the version is `<line>.N`, the end of
# security support is `YYYY-MM`.
PYLINE_RE = re.compile(r"3\.[0-9]{1,3}")
PYVER_RE = re.compile(r"3\.[0-9]{1,3}\.[0-9]{1,4}")
EOL_RE = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])")


def value_problem(key: str, value: object, env: dict[str, str] | None = None) -> str | None:
    """Why `value` is not a valid pin for `key` (None: valid). `env` (the other
    pins) lets PYTHON_VERSION be checked against PYTHON_LINE."""
    if not isinstance(value, str):
        return f"not a string ({type(value).__name__})"
    if key == "PYTHON_LINE":
        rx, what = PYLINE_RE, "a Python line 3.N"
    elif key == "PYTHON_LINE_EOL":
        rx, what = EOL_RE, "a month YYYY-MM"
    elif key == "PYTHON_VERSION":
        if not PYVER_RE.fullmatch(value):
            return "invalid value, want a Python version 3.N.N"
        line = (env or {}).get("PYTHON_LINE")
        if line is not None and not value.startswith(line + "."):
            return f"invalid value, want a version in PYTHON_LINE {line}"
        return None
    elif key.endswith("_SHA256"):
        rx, what = SHA256_RE, "64 lowercase hex digits"
    elif key.endswith("_IMAGE"):
        rx, what = IMAGE_RE, "name:tag@sha256:<64 hex>"
    else:
        rx, what = VERSION_RE, "a version ([0-9A-Za-z.+~:@-], at most 80)"
    return None if rx.fullmatch(value) else f"invalid value, want {what}"


class UpdateError(Exception):
    pass


def read_env(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = LINE_RE.fullmatch(line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def write_env(text: str, new: dict[str, str]) -> str:
    """Replace values in place, keeping comments and order. Unknown key: error."""
    have = read_env(text)
    merged = {**have, **new}  # PYTHON_VERSION is checked against the PYTHON_LINE it lands with
    for k in new:
        if k not in have:
            raise UpdateError(f"versions.env has no {k}")
        if value_problem(k, new[k], merged) or re.search(r"[\x00-\x1f\x7f-\x9f=\s]", new[k]):
            raise UpdateError(f"refusing to write an invalid value for {k}")
    out = []
    for line in text.splitlines(keepends=True):
        m = LINE_RE.fullmatch(line.strip())
        if m and m.group(1) in new:
            nl = "\n" if line.endswith("\n") else ""
            line = f"{m.group(1)}={new[m.group(1)]}{nl}"
        out.append(line)
    return "".join(out)


def vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


_GH_TOKEN: list[str | None] = []


def github_token() -> str | None:
    """The host user's GitHub token (env, else `gh auth token`), for the API
    rate limit only. Sent to api.github.com and nowhere else."""
    if not _GH_TOKEN:
        tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if not tok and shutil.which("gh"):
            r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, cwd="/")
            tok = r.stdout.strip() if r.returncode == 0 else None
        _GH_TOKEN.append(tok or None)
    return _GH_TOKEN[0]


def _get(url: str) -> bytes:
    headers = dict(UA)
    if url.startswith("https://api.github.com/") and (tok := github_token()):
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def _json(url: str):
    return json.loads(_get(url))


def apt_latest(packages_text: str, package: str) -> str:
    best = None
    for stanza in packages_text.split("\n\n"):
        f = dict(
            line.split(": ", 1) for line in stanza.splitlines() if ": " in line and line[0] != " "
        )
        if (
            f.get("Package") == package
            and "Version" in f
            and (best is None or vkey(f["Version"]) > vkey(best))
        ):
            best = f["Version"]
    if best is None:
        raise UpdateError(f"package {package} not in Packages index")
    return best


def node_latest(index: list, major: str) -> str:
    for rel in index:  # index.json is newest first
        if rel["version"].startswith(f"v{major}."):
            return rel["version"][1:]
    raise UpdateError(f"no Node.js v{major} release")


def python_finals(releases: list) -> list[str]:
    """Versions `3.N.N` of the final CPython releases in the python.org list."""
    return [
        r["name"].split()[-1]
        for r in releases
        if not r.get("pre_release") and re.fullmatch(r"Python 3\.\d+\.\d+", r.get("name", ""))
    ]


def python_latest(releases: list, line: str) -> str:
    """The newest final `<line>.N` release (PLAN §2.9)."""
    finals = [v for v in python_finals(releases) if v.startswith(line + ".")]
    if not finals:
        raise UpdateError(f"no final CPython {line} release found")
    return max(finals, key=vkey)


def python_new_line(releases: list, line: str) -> str | None:
    """`3.(N+1)` when the list has its final `.0` release, else None."""
    if not PYLINE_RE.fullmatch(line):
        raise UpdateError(f"PYTHON_LINE {line!r} is not a Python line 3.N")
    nxt = f"3.{int(line.split('.')[1]) + 1}"
    return nxt if f"{nxt}.0" in python_finals(releases) else None


def gh_release(repo: str, asset: str, fetch=_json) -> tuple[str, str]:
    """(version, sha256) of the latest release of `repo`. `asset` may hold
    `{version}` (the tag without a leading `v`) when the file name has the version."""
    d = fetch(f"https://api.github.com/repos/{repo}/releases/latest")
    tag = d["tag_name"].removeprefix("v")
    asset = asset.replace("{version}", tag)
    for a in d.get("assets", []):
        if a["name"] == asset:
            dig = a.get("digest") or ""
            if not dig.startswith("sha256:"):
                raise UpdateError(f"{repo} {asset}: no sha256 digest")
            return tag, dig.split(":", 1)[1]
    raise UpdateError(f"{repo}: asset {asset} missing")


PYTHON_RELEASES = "https://www.python.org/api/v2/downloads/release/?is_published=true"
LOOKUP_ERRORS = (UpdateError, urllib.error.URLError, OSError, KeyError, ValueError)


def _try(out: dict[str, str], keys: tuple[str, ...], fn: Callable[[], object]) -> None:
    """Run one source lookup; on failure mark only its keys as failed."""
    try:
        vals = fn()
    except LOOKUP_ERRORS as e:
        reason = str(e).splitlines()[0][:80] if str(e) else type(e).__name__
        for k in keys:
            out[k] = f"{FAILED}: {reason})"
        return
    if len(keys) == 1:
        vals = (vals,)
    vals = tuple(vals)
    if len(vals) != len(keys):
        for k in keys:
            out[k] = f"{FAILED}: lookup returned {len(vals)} values)"
        return
    bad = [(k, why) for k, v in zip(keys, vals, strict=True) if (why := value_problem(k, v))]
    if bad:  # one bad value fails the whole source (version and checksum go together)
        for k in keys:
            out[k] = f"{FAILED}: {bad[0][0]}: {bad[0][1]})"
        return
    out.update(zip(keys, vals, strict=True))


def lookup(
    current: dict[str, str], fetch_json=_json, fetch=_get, releases_out: list | None = None
) -> dict[str, str]:
    """Latest value for each pin (and its paired checksum). Network I/O.
    A source that fails marks its keys with a FAILED value; others still resolve.
    `releases_out` gets the python.org release list (for the new-line notice)."""
    out: dict[str, str] = {}
    claude = (
        "https://downloads.claude.ai/claude-code/apt/stable/dists/stable/main/binary-amd64/Packages"
    )
    _try(out, ("CLAUDE_CODE_VERSION",), lambda: apt_latest(fetch(claude).decode(), "claude-code"))
    _try(
        out,
        ("GH_VERSION", "GH_SHA256"),
        lambda: gh_release("cli/cli", "gh_{version}_linux_amd64.deb", fetch_json),
    )

    def node() -> tuple[str, str]:
        major = current.get("NODE_VERSION", "24").split(".")[0]
        v = node_latest(fetch_json("https://nodejs.org/dist/index.json"), major)
        if why := value_problem("NODE_VERSION", v):
            raise UpdateError(f"NODE_VERSION: {why}")
        sums = fetch(f"https://nodejs.org/dist/v{v}/SHASUMS256.txt").decode()
        fname = f"node-v{v}-linux-x64.tar.xz"
        m = re.search(rf"^([0-9a-f]{{64}})  {re.escape(fname)}$", sums, re.M)
        if not m:
            raise UpdateError(f"{fname} not in SHASUMS256.txt")
        return v, m.group(1)

    _try(out, ("NODE_VERSION", "NODE_SHA256"), node)
    for key, pkg in (
        ("CODEX_VERSION", "@openai/codex"),
        ("PI_VERSION", "@earendil-works/pi-coding-agent"),
        ("PI_MCP_ADAPTER_VERSION", "pi-mcp-adapter"),
    ):
        _try(
            out,
            (key,),
            lambda pkg=pkg: fetch_json(f"https://registry.npmjs.org/{pkg}/latest")["version"],
        )
    _try(
        out,
        ("OLLAMA_VERSION", "OLLAMA_SHA256"),
        lambda: gh_release("ollama/ollama", "ollama-linux-amd64.tar.zst", fetch_json),
    )
    _try(
        out,
        ("UV_VERSION", "UV_SHA256"),
        lambda: gh_release("astral-sh/uv", "uv-x86_64-unknown-linux-gnu.tar.gz", fetch_json),
    )

    def python() -> str:
        line = current.get("PYTHON_LINE")
        if line is None:
            raise UpdateError("versions.env has no PYTHON_LINE")
        rels = fetch_json(PYTHON_RELEASES)
        if releases_out is not None:
            releases_out[:] = rels
        return python_latest(rels, line)

    _try(out, ("PYTHON_VERSION",), python)

    def ubuntu() -> str:
        img = current.get("UBUNTU_IMAGE", "ubuntu:24.04@").split("@")[0]
        r = docker.run(
            ["docker", "buildx", "imagetools", "inspect", img, "--format", "{{json .Manifest}}"]
        )
        return f"{img}@{json.loads(r.stdout)['digest']}"

    _try(out, ("UBUNTU_IMAGE",), ubuntu)
    return out


@dataclass
class Row:
    key: str
    current: str
    latest: str

    @property
    def status(self) -> str:
        if self.latest == "(manual)":
            return "manual"
        if self.latest.startswith(FAILED):
            return "failed"
        return "current" if self.current == self.latest else "newer"


def table(current: dict[str, str], latest: dict[str, str]) -> list[Row]:
    return [Row(k, v, latest.get(k, "(manual)")) for k, v in current.items()]


def format_table(rows: list[Row]) -> str:
    w = max(len(r.key) for r in rows)
    lines = [f"{'PIN':<{w}}  {'STATUS':<7}  CURRENT -> LATEST"]
    for r in rows:
        cur, lat = r.current, r.latest
        if len(cur) > 40:
            cur, lat = cur[:16] + "…" + cur[-8:], lat[:16] + "…" + lat[-8:]
        lines.append(
            f"{r.key:<{w}}  {r.status:<7}  {cur}"
            + {"newer": f" -> {lat}", "failed": f"  {r.latest}"}.get(r.status, "")
        )
    return "\n".join(term.clean(x) for x in lines)


def candidate_tag(repo: Path) -> str | None:
    """`agentbox/agent:<hash>` of the inputs on disk, or None when they cannot
    be hashed (the build has failed then too)."""
    try:
        return f"{images.AGENT_REPO}:{images.agent_hash(repo)}"
    except (images.ImageError, OSError):
        return None


def drop_candidate(tag: str, prev: str | None) -> None:
    """Rollback of a failed build (PLAN §2.10): remove the candidate tag so the
    newest non-current agent image stays the last good one. No `-f`; a refusal
    or a missing tag is ignored. Not when the candidate is the previous image."""
    try:
        cid = docker.image_id(tag)
        if cid is not None and cid == prev:
            return
        docker.run(["docker", "image", "rm", tag], check=False, timeout=120)
    except (docker.DockerError, OSError):
        pass


def apply(
    repo: Path,
    latest: dict[str, str],
    build: Callable[[], None],
    doctor: Callable[[], bool],
    relock: Callable[[], None] | None = None,
    check: Callable[[], None] | None = None,
    info: dict | None = None,
) -> bool:
    """Write versions.env, rebuild, (check,) run doctor. On any failure restore
    the keys this update changed (other edits to versions.env stay), the adapter
    files it touched, and re-point agentbox/agent:latest at the previous image.
    Returns True on success.

    `check` runs after the build and before doctor and raises to fail (the
    lock check, PLAN §2.9). `info` gets `step` (write, relock, build, check,
    doctor: the last step started) and, on failure, `error` (one line)."""
    info = info if info is not None else {}
    env_file = repo / "images/agent/versions.env"
    lock = repo / "images/agent/pi-mcp-adapter/package-lock.json"
    pkg = repo / "images/agent/pi-mcp-adapter/package.json"
    old_env, old_lock, old_pkg = env_file.read_text(), lock.read_bytes(), pkg.read_bytes()
    prev = docker.image_id(images.AGENT_LATEST)
    candidate: str | None = None  # the new hash tag; set once the build has returned
    cur = read_env(old_env)
    changes = {
        k: v for k, v in latest.items() if k in cur and cur[k] != v and not v.startswith(FAILED)
    }
    if not changes:
        print("all pins are current")
        return True
    info["changes"] = dict(changes)
    info["step"] = "write"
    try:
        env_file.write_text(write_env(old_env, changes))
        if "PI_MCP_ADAPTER_VERSION" in changes:
            info["step"] = "relock"
            p = json.loads(old_pkg)
            p.setdefault("dependencies", {})["pi-mcp-adapter"] = changes["PI_MCP_ADAPTER_VERSION"]
            pkg.write_text(json.dumps(p, indent=2) + "\n")
            if relock is None:
                raise UpdateError("pi-mcp-adapter changed but no relock step")
            relock()
        info["step"] = "build"
        build()
        candidate = candidate_tag(repo)
        if check is not None:
            info["step"] = "check"
            check()
        info["step"] = "doctor"
        if not doctor():
            raise UpdateError("doctor failed on the new image")
        return True
    except BaseException as e:  # also KeyboardInterrupt: never leave a half update
        info["error"] = (str(e).strip() or type(e).__name__).splitlines()[0]
        print(term.clean(f"agentbox update: {e!r}; rolling back"))
        try:  # only the keys this update changed: other edits made meanwhile stay
            env_file.write_text(write_env(env_file.read_text(), {k: cur[k] for k in changes}))
        except (UpdateError, OSError) as re_:
            print(term.clean(f"agentbox update: cannot restore versions.env: {re_}"))
        if "PI_MCP_ADAPTER_VERSION" in changes:
            lock.write_bytes(old_lock)
            pkg.write_bytes(old_pkg)
        if prev is not None:
            docker.run(["docker", "tag", prev, images.AGENT_LATEST])
        if candidate is not None:
            drop_candidate(candidate, prev)
        if not isinstance(e, Exception):
            raise
        return False
