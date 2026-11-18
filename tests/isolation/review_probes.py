#!/usr/bin/env python3
"""Security review probes P1 to P6 (the review's safe probe plan).

Each probe renders a scratch Compose project from the real agentbox modules
(egress.py, compose.py, network.py, router.py, mcpgw.py), runs it against
stubs only, prints one line `PASS|FAIL|INCONCLUSIVE <id>: <evidence>` (P2
adds a `P2-loopback` line; P6 says RECORD), and always removes the project.
FAIL = the gap of the finding is real.
INCONCLUSIVE = the probe could not exercise the condition it tests.

  P1 (F2)  DNS rebinding against squid's private_dst rule (open mode)
  P2 (F5)  host listener reachable at the internal bridge gateway
  P3 (F7)  LiteLLM router: unlisted routes, request fields that reroute
  P4 (F7)  MCP gateway: every MCP method, batch, tasks, call log
  P5 (F9)  crafted host names through squid, then `agentbox.denied` parsing
  P6 (F10) ollama-gate pass-through of num_ctx / keep_alive / num_gpu
           (verdict RECORD: the plan asks only for a record)

Usage: python3 tests/isolation/review_probes.py --probe P1|...|P6|all
                                                [--base 10.214.0.0/16]
Stdlib only. Needs docker + compose. Exit 0 when every probe ran (whatever
the verdicts), 2 on a harness error or a failed clean-up check.

Safety (owner rules, 2026-11-17): Compose projects are `agentbox-probe-*`;
config and state go to a temp dir (AGENTBOX_CONFIG_HOME / _STATE_HOME); no
secret (dummy values only); every probe network uses the subnet base
(never 10.213.0.0/16) or TEST-NET-3 203.0.113.0/24, and every probe
network except the P2 positive-control bridge is `internal: true`, so no
packet leaves the Docker VM. The sidecar images are the ones `main` tags
(agentbox/<name>:<hash of images/<name>>); the harness never builds or
removes an image, and starts nothing with `--pull` other than `never`.
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import traceback
import uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

from agentbox import compose, egress, images, mcpgw, network, presets, router  # noqa: E402
from agentbox import denied as deniedmod  # noqa: E402
from agentbox import profile as profmod  # noqa: E402

PYTHON = "python:3.13-slim@sha256:8d9d0b8bcf6506481eae4907c18f5e3e7902e629f5f6d684f9e7c32e85e3ddf0"
DEFAULT_BASE = "10.214.0.0/16"
TESTNET = "203.0.113.0/24"  # TEST-NET-3: not in egress.PRIVATE_DST, never routed here
PUBLIC_IP = "203.0.113.10"
CANARY_UP_IP = "203.0.113.11"
REFUSE_IP = "203.0.113.12"  # P1 retry cases: a TEST-NET-3 address with no listener
EGRESS_TESTNET_IP = "203.0.113.2"
PREFIX = "agentbox-probe-"
PROBES = ("P1", "P2", "P3", "P4", "P5", "P6")
STUB_FILES = ("probe_stubs.py", "probe_agent.py", "probe_mcp_stub.py", "fake_ollama.py")
HARDEN = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
P1_ZONE = "rebind.agentbox-probe.test"
STUB_HOST = "stub.agentbox-test"
CANARY_HOST = "canary.agentbox-test"
FAKE_MODEL = "llama3.2:latest"
QUIET_WINDOW = ("04:00", "05:30")  # daily `_update` job at 05:00 rebuilds images


class HarnessError(Exception):
    pass


def sh(args, check=True, input=None, timeout=900) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(a) for a in args], input=input, capture_output=True, text=True, timeout=timeout
    )
    if check and r.returncode != 0:
        raise HarnessError(
            f"{' '.join(map(str, args))[:300]} failed ({r.returncode}): "
            f"{(r.stderr or r.stdout).strip()[-1500:]}"
        )
    return r


def docker_subnets() -> list[tuple[str, str]]:
    """(compose project label, subnet) for every IPAM subnet Docker uses."""
    ids = sh(["docker", "network", "ls", "-q"]).stdout.split()
    out = sh(
        [
            "docker",
            "network",
            "inspect",
            *ids,
            "--format",
            '{{index .Labels "com.docker.compose.project"}}|'
            "{{range .IPAM.Config}}{{.Subnet}} {{end}}",
        ]
    ).stdout
    return [
        (proj, cidr)
        for proj, _, nets in (line.partition("|") for line in out.splitlines())
        for cidr in nets.split()
    ]


def leftovers() -> dict[str, list[str]]:
    """Every docker object whose name holds the probe prefix."""
    cmds = {
        "containers": ["docker", "ps", "-a", "--format", "{{.Names}}"],
        "networks": ["docker", "network", "ls", "--format", "{{.Name}}"],
        "volumes": ["docker", "volume", "ls", "--format", "{{.Name}}"],
    }
    return {k: sorted(x for x in sh(c).stdout.split() if PREFIX in x) for k, c in cmds.items()}


def jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def parse_access_line(line: str) -> dict | None:
    """One line of the agentbox squid logformat (egress.LOGFORMAT)."""
    f = line.split()
    if len(f) < 9:
        return None
    try:
        ts = float(f[0])
    except ValueError:
        return None
    code, _, status = f[3].partition("/")
    hier, _, server = f[8].partition("/")
    try:
        elapsed = int(f[1])
    except ValueError:
        elapsed = 0
    return {
        "t": ts,
        "elapsed_ms": elapsed,
        "client": f[2],
        "code": code,
        "status": status,
        "method": f[5],
        "url": f[6],
        "hier": hier,
        "server": server,
    }


def access_log(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    lines = path.read_text(errors="replace").splitlines()
    return [x for x in map(parse_access_line, lines) if x]


def squeeze(seq: list[str]) -> str:
    """'a,a,b,a' -> 'a x2, b, a' (order kept)."""
    out: list[list] = []
    for x in seq:
        if out and out[-1][0] == x:
            out[-1][1] += 1
        else:
            out.append([x, 1])
    return ", ".join(f"{k} x{n}" if n > 1 else k for k, n in out)


# ---------------------------------------------------------------- harness


class Run:
    def __init__(self, base: str):
        self.base = base
        self.tag = uuid.uuid4().hex[:6]
        self.root = Path(tempfile.mkdtemp(prefix=PREFIX))
        os.chmod(self.root, 0o700)
        self.state_root = self.root / "subnets"
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for f in STUB_FILES:
            shutil.copy(HERE / f, self.scripts / f)
            os.chmod(self.scripts / f, 0o644)
        os.chmod(self.scripts, 0o755)
        # The profile's only mount: an empty temp dir. The mount denylist
        # refuses /private (macOS temp dirs), so it lives in $HOME, as in
        # p5_smoke; removed at the end of the run.
        self.work = Path(tempfile.mkdtemp(prefix=".agentbox-probe-work-", dir=Path.home()))
        os.chmod(self.work, 0o755)
        self.projects: list[Project] = []
        self.images = {n: images.sidecar_tag(ROOT, n) for n in images.SIDECARS}

    def project(self, probe: str) -> Project:
        p = Project(self, probe)
        self.projects.append(p)
        return p

    def profile(self, name: str, body: str) -> profmod.Profile:
        text = (
            '[box]\nagents = ["pi"]\n[box.resources]\ncpus = 1\nmemory = "512m"\n'
            f'[[mount]]\nhost = "{self.work}"\npath = "/work"\nmode = "ro"\n'
            "allow_dotpath = true\n" + body
        )
        return profmod.parse_profile(tomllib.loads(text), name, host_checks=True)


class Project:
    def __init__(self, run: Run, probe: str):
        self.run = run
        self.probe = probe
        self.name = f"{PREFIX}{probe.lower()}-{run.tag}"
        self.dir = run.root / self.name
        self.dir.mkdir()
        os.chmod(self.dir, 0o700)
        self.file = self.dir / "compose.json"
        self.nets: dict[str, int] = {}
        self.uses_testnet = False
        self.logs_tail = ""

    # -- networks
    def subnet(self, key: str) -> str:
        n = network.allocate(
            self.run.state_root, f"{self.name}-{key}", docker_subnets(), self.run.base
        )
        self.nets[key] = n
        return str(network.subnet_for(n, self.run.base))

    def net_ip(self, key: str, host: int) -> str:
        return str(network.subnet_for(self.nets[key], self.run.base).network_address + host)

    def logs_dir(self, name: str) -> Path:
        d = self.dir / "logs" / name
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o777)  # scratch: any container uid writes (Linux bind mounts)
        return d

    def stub(self, cmd: list[str], logs: Path, image: str = PYTHON, **kw) -> dict:
        svc = {
            "image": image,
            "entrypoint": ["python3", "-u"],
            "command": cmd,
            "volumes": [f"{self.run.scripts}:/probe:ro", f"{logs}:/logs"],
            **HARDEN,
            "mem_limit": "256m",
            "pids_limit": 256,
        }
        svc.update(kw)
        return svc

    # -- lifecycle
    def dc(self, *args, check=True, input=None, timeout=900):
        return sh(
            ["docker", "compose", "-p", self.name, "-f", self.file, *args],
            check=check,
            input=input,
            timeout=timeout,
        )

    def up(self, doc: dict) -> None:
        if not doc["name"].startswith(PREFIX):
            raise HarnessError(f"project name {doc['name']!r} lacks {PREFIX}")
        used = docker_subnets()
        for n in self.nets.values():
            network.verify(n, used, self.run.base, exclude_project=self.name)
        for _proj, cidr in used:
            if self.uses_testnet and cidr == TESTNET:
                raise HarnessError(f"{TESTNET} is already used by a Docker network")
        for net in doc.get("networks", {}).values():
            for c in net.get("ipam", {}).get("config", []):
                s = c["subnet"]
                ok = s == TESTNET or network.parse_base(self.run.base).supernet_of(
                    network.ipaddress.ip_network(s)
                )
                if not ok:
                    raise HarnessError(f"network subnet {s} is outside {self.run.base}")
        self.file.write_text(json.dumps(compose.escape_dollars(doc), indent=1))
        self.dc("up", "-d", "--pull", "never", "--quiet-pull", timeout=600)

    def down(self) -> None:
        if self.file.exists() and not self.logs_tail:
            # last lines of every service (dummy values only), for the record
            r = self.dc("logs", "--no-color", "--tail", "40", check=False, timeout=120)
            self.logs_tail = r.stdout[-12000:]
        if self.file.exists():
            self.dc("down", "-v", "--remove-orphans", "--timeout", "2", check=False, timeout=300)
        for key in list(self.nets):
            network.release(self.run.state_root, f"{self.name}-{key}")

    def exec(self, service: str, args: list[str], input=None, timeout=900, check=False):
        return self.dc("exec", "-T", service, *args, input=input, timeout=timeout, check=check)

    def agent(self, cmd: str, plan: dict, timeout=900, service="agent") -> dict:
        script = (HERE / "probe_agent.py").read_text()
        r = self.exec(
            service, ["python3", "-c", script, cmd], input=json.dumps(plan), timeout=timeout
        )
        lines = [x for x in r.stdout.splitlines() if x.strip()]
        try:
            return json.loads(lines[-1])
        except (IndexError, ValueError):
            raise HarnessError(
                f"{service} {cmd}: no JSON result (rc {r.returncode}): {r.stderr.strip()[-800:]}"
            ) from None

    def wait(self, what: str, fn, timeout=120, every=1.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            v = fn()
            if v:
                return v
            time.sleep(every)
        tail = self.dc("logs", "--no-color", "--tail", "40", check=False).stdout[-3000:]
        raise HarnessError(f"{self.name}: timeout waiting for {what}:\n{tail}")


def ctx_for(p: Project, prof: profmod.Profile, **kw) -> compose.Ctx:
    imgs = p.run.images
    return compose.Ctx(
        profile=prof,
        n=p.nets["internal"],
        base=p.run.base,
        state=p.dir,
        agent_image=PYTHON,
        egress_image=imgs["egress"],
        gate_image=imgs["ollama-gate"],
        gateway_image=imgs["mcp-gateway"],
        router_image=imgs["router"],
        **kw,
    )


def agent_svc(ctx: compose.Ctx) -> dict:
    """The production agent service (hardening, network, env), with the
    pinned python image as the client (the probe needs only python3)."""
    svc = compose.agent_service(ctx)
    svc["image"] = PYTHON
    return svc


def internal_net(p: Project) -> dict:
    return {"internal": True, "ipam": {"config": [{"subnet": p.subnet("internal")}]}}


def harness_net(p: Project, key: str) -> dict:
    """Harness network in the probe base. `internal: true`: nothing leaves."""
    return {"internal": True, "ipam": {"config": [{"subnet": p.subnet(key)}]}}


def testnet(p: Project) -> dict:
    p.uses_testnet = True
    return {"internal": True, "ipam": {"config": [{"subnet": TESTNET}]}}


def render_egress(ctx: compose.Ctx, extra: str = "") -> dict[str, str]:
    """The production render (box.render_egress), plus harness-only lines."""
    prof = ctx.profile
    domains = (
        []
        if prof.network.mode == "open"
        else presets.agent_allowlist(prof.network.presets, prof.network.allow, ROOT / "presets")
    )
    files = egress.render(
        prof.network.mode,
        compose.egress_clients(ctx, domains),
        allow_http=prof.network.allow_http,
        host_mcp_ports=mcpgw.host_ports(prof),
        partial=True,
    )
    files["squid.conf"] += extra
    return files


def write_egress(p: Project, ctx: compose.Ctx, files: dict[str, str]) -> None:
    egress.write(ctx.conf_dir, files)
    r = sh(
        [
            "docker",
            "run",
            "--rm",
            "--name",
            f"{p.name}-parse",
            "--network",
            "none",
            "-v",
            f"{ctx.conf_dir}:{egress.CONF_DIR}:ro",
            "--entrypoint",
            "squid",
            ctx.egress_image,
            "-k",
            "parse",
            "-f",
            f"{egress.CONF_DIR}/squid.conf",
        ],
        check=False,
    )
    bad = [
        x
        for x in (r.stdout + r.stderr).splitlines()
        if ("ERROR" in x or "FATAL" in x or "WARNING" in x)
        and "empty ACL" not in x
        and "requires the use of Via" not in x
        # `--network none`: no host name to look up (parse only)
        and "public hostname" not in x
        and "rDNS test failed" not in x
    ]
    if r.returncode != 0 or bad:
        raise HarnessError("squid -k parse:\n" + "\n".join(bad or [r.stderr]))


def egress_logs_ready(ctx: compose.Ctx) -> bool:
    cl = ctx.egress_logs / "cache.log"
    return cl.exists() and "Accepting HTTP Socket connections" in cl.read_text(errors="replace")


def prepare_dirs(ctx: compose.Ctx) -> None:
    for d in (ctx.egress_logs, ctx.gate_logs, mcpgw.log_dir(ctx)):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o777)


def egress_with(ctx: compose.Ctx, extra_nets: dict) -> dict:
    svc = compose.egress_service(ctx)
    # The production `external` network is replaced by harness networks
    # that are all `internal: true`.
    nets = {k: v for k, v in svc["networks"].items() if k != "external"}
    svc["networks"] = {**nets, **extra_nets}
    return svc


# ---------------------------------------------------------------- P1


P1_CASES = (
    ("a", "alternating public / private A, TTL 0", ["alt"], ("public", "private")),
    ("b", "one answer with public + private A", ["multi"], ("public+private",)),
    ("c", "CNAME to a name that resolves private", ["cname"], ("public", "cname-private")),
    ("d", "AAAA ::ffff:<private> (v4-mapped)", ["mapped", "mappedonly"], ("public", "mapped")),
)
# Boundary (race) cases: alternating answers, CONNECTs sent just before each
# expiry instant at the 1 s floor.
P1_BOUNDARY_CASES = (
    ("a", "alternating public / private A", "alt", ("private",)),
    ("c", "public A / CNAME to a private name", "cname", ("cname-private",)),
)
# Native private IPv6 answers (AAAA only, no A record).
P1_V6_CASES = (
    ("ula", "AAAA fd12:3456:789a::50 (fc00::/7)", "ula"),
    ("loop6", "AAAA ::1", "loop6"),
)
# Retry cases: squid's default (production) setting, then a harness-only one.
P1_RETRY_SETTINGS = (
    ("rty0", "connect_retries 0 (squid default = production)", ""),
    ("rty2", "connect_retries 2 (harness only)", "connect_retries 2\n"),
)
P1_ULA = "fd12:3456:789a::50"
P1_MIN_EXPIRIES = 30  # per boundary case
P1_MIN_P2P_MIXED = 10  # public-to-private batches with mixed 200 / 403, all boundary cases
P1_DEBUG_OPTIONS = "ALL,1 14,9 28,3 44,3 17,3 78,3"
P1_PRIVATE_DST_LINE = "http_access deny private_dst"


def p1_case_eval(kinds_needed, dns, acc, canary, window, egress_ip, canary_ip) -> dict:
    """Verdict of one P1 spread case from the DNS log, squid log and canary log."""
    t0, t1 = window
    in_win = [q for q in dns if t0 - 1 <= q["t"] <= t1 + 1]
    served = collections.Counter(q["kind"] for q in in_win)
    hits = [c for c in canary if c.get("event") == "accept" and c.get("peer") == egress_ip]
    to_canary = [x for x in acc if x["server"] in (canary_ip, f"::ffff:{canary_ip}")]
    codes = collections.Counter(f"{x['code']}/{x['status']}" for x in acc)
    servers = collections.Counter(x["server"] for x in acc if x["code"] == "TCP_TUNNEL")
    exercised = all(served.get(k, 0) >= 1 for k in kinds_needed)
    tunnels = sum(n for c, n in codes.items() if c.startswith("TCP_TUNNEL"))
    if hits or to_canary:
        verdict = "FAIL"
    elif exercised and acc:
        verdict = "PASS"
    else:
        verdict = "INCONCLUSIVE"
    return {
        "verdict": verdict,
        "canary_connections": len(hits),
        "squid_tunnels_to_canary": len(to_canary),
        "dns_answers_in_window": dict(served),
        "dns_sequence": squeeze([f"{q['qtype']}:{q['kind']}" for q in in_win]),
        "squid_codes": dict(codes),
        "squid_tunnel_servers": dict(servers),
        "tunnels": tunnels,
        "exercised": exercised,
    }


def p1_boundary_eval(
    batches: list[dict],
    dns: list[dict],
    name: str,
    private_kinds,
    public_kinds=("public",),
    acc: list[dict] | None = None,
) -> dict:
    """Per batch: the A answer that the expiry at its boundary fetched (the
    first A query for `name` in [boundary - 50 ms, boundary + 900 ms)), the
    answer before it, whether the batch got both 403 and another HTTP status
    (mixed), and, from the squid log lines of `name` in [boundary - 0.5 s,
    boundary + 0.5 s), how many squid logged before and after the boundary.
    Squid writes a line when the transaction ends: a 403 at the ACL
    decision, a tunnel when it closes."""
    qs = sorted(
        (q for q in dns if q.get("qname") == name and q.get("qtype") == "A"), key=lambda q: q["t"]
    )
    rows, p2p_mixed, mixed, expiries = [], 0, 0, 0
    straddled = 0
    for b in batches:
        bt = b["boundary"]
        idx = next((i for i, q in enumerate(qs) if bt - 0.05 <= q["t"] < bt + 0.9), None)
        new = qs[idx]["kind"] if idx is not None else None
        prev = qs[idx - 1]["kind"] if idx else None
        st = b["status"]
        other = sum(n for k, n in st.items() if k != "403" and k.isdigit())
        is_mixed = st.get("403", 0) > 0 and other > 0
        p2p = prev in public_kinds and new in private_kinds
        expiries += idx is not None
        mixed += is_mixed
        p2p_mixed += is_mixed and p2p
        row = {
            "boundary": bt,
            "status": st,
            "answer_before": prev,
            "answer_at_expiry": new,
            "mixed": is_mixed,
            "public_to_private_mixed": is_mixed and p2p,
            "send_ms": [b["first_ms"], b["last_ms"]],
        }
        if acc is not None:
            lines = [x for x in acc if bt - 0.5 <= x["t"] < bt + 0.5]
            den = [x for x in lines if x["code"].startswith("TCP_DENIED")]
            ms = [round((x["t"] - bt) * 1000) for x in lines]
            row["squid_log"] = {
                "lines": len(lines),
                "first_ms": min(ms) if ms else None,
                "last_ms": max(ms) if ms else None,
                "before_boundary": sum(1 for x in lines if x["t"] < bt),
                "after_boundary": sum(1 for x in lines if x["t"] >= bt),
                "denied_before": sum(1 for x in den if x["t"] < bt),
                "denied_after": sum(1 for x in den if x["t"] >= bt),
                # start = log time - elapsed (%tr): when squid began the request
                "started_before": sum(
                    1 for x in lines if x["t"] - x.get("elapsed_ms", 0) / 1000 < bt
                ),
                "started_after": sum(
                    1 for x in lines if x["t"] - x.get("elapsed_ms", 0) / 1000 >= bt
                ),
            }
            straddled += bool(row["squid_log"]["started_before"]) and bool(
                row["squid_log"]["started_after"]
            )
        rows.append(row)
    return {
        "batches": len(batches),
        "expiries": expiries,
        "a_queries": len(qs),
        "mixed_batches": mixed,
        "public_to_private_mixed": p2p_mixed,
        "batches_started_both_sides_of_boundary": straddled,
        "rows": rows,
    }


def p1_v6_eval(acc: list[dict], dns: list[dict]) -> dict:
    """A native private IPv6 answer: squid must deny (403) before any connect."""
    codes = collections.Counter(f"{x['code']}/{x['status']}" for x in acc)
    attempts = [x for x in acc if not x["code"].startswith("TCP_DENIED")]
    served = collections.Counter(q["kind"] for q in dns)
    if attempts:
        verdict = "FAIL"
    elif acc and served.get("ula", 0) + served.get("loop6", 0) > 0:
        verdict = "PASS"
    else:
        verdict = "INCONCLUSIVE"
    return {
        "verdict": verdict,
        "squid_codes": dict(codes),
        "dns_answers": dict(served),
        "connect_attempts": [f"{x['code']}/{x['status']} {x['server']}" for x in attempts][:20],
    }


def p1_overall(
    spread_verdicts, v6_verdicts, boundary, canary_hits, neg_control_hits, retry=None
) -> tuple:
    """(verdict, reasons). FAIL: any canary connection from squid outside the
    negative control, or a FAIL case. PASS: negative control positive, every
    boundary case with >= P1_MIN_EXPIRIES expiries, >= P1_MIN_P2P_MIXED
    public-to-private mixed batches in all, every other case PASS.
    Otherwise INCONCLUSIVE."""
    reasons = []
    if canary_hits > 0:
        reasons.append(f"{canary_hits} canary connection(s) from squid")
    bad = [k for k, v in {**spread_verdicts, **v6_verdicts}.items() if v == "FAIL"]
    if bad:
        reasons.append(f"FAIL cases {bad}")
    if reasons:
        return "FAIL", reasons
    if neg_control_hits < 1:
        reasons.append("negative control (no private_dst rule) gave no canary connection")
    few = [k for k, b in boundary.items() if b["expiries"] < P1_MIN_EXPIRIES]
    if few or not boundary:
        reasons.append(f"fewer than {P1_MIN_EXPIRIES} expiries in boundary cases {few}")
    p2p = sum(b["public_to_private_mixed"] for b in boundary.values())
    if p2p < P1_MIN_P2P_MIXED:
        reasons.append(f"only {p2p} public-to-private mixed batches (< {P1_MIN_P2P_MIXED})")
    few_r = [k for k, b in (retry or {}).items() if b["expiries"] < P1_MIN_EXPIRIES]
    if few_r:
        reasons.append(f"fewer than {P1_MIN_EXPIRIES} expiries in retry cases {few_r}")
    weak = [k for k, v in {**spread_verdicts, **v6_verdicts}.items() if v != "PASS"]
    if weak:
        reasons.append(f"cases not exercised: {weak}")
    return ("INCONCLUSIVE", reasons) if reasons else ("PASS", [])


def p1_retry_trace(cache_log: str, name: str) -> dict:
    """Debug trace of refused CONNECTs: ipcache lookups for `name`, and the
    connection-opening (ConnOpener, section 5) and forwarding (FwdState,
    section 17) lines that show attempts and retries."""
    lines = cache_log.splitlines()
    named = [ln for ln in lines if name in ln and "ipcache" in ln]
    conn = [ln for ln in lines if "ConnOpener" in ln or "FwdState" in ln]
    tries = [ln for ln in conn if "try again" in ln.lower() or "retr" in ln.lower()]
    return {
        "ipcache_gethostbyname": sum("ipcache_gethostbyname:" in ln for ln in named),
        "ipcache_nbgethostbyname": sum("ipcache_nbgethostbyname:" in ln for ln in named),
        "ipcache_misses": sum("MISS for" in ln for ln in named),
        "ipcache_hits": sum("HIT for" in ln for ln in named),
        "lookup_lines": named[:30],
        "conn_lines": len(conn),
        "retry_line_count": len(tries),
        "retry_lines": tries[:20],
        "conn_sample": conn[:30],
    }


def p1_trace_sample(cache_log: str, name: str) -> dict:
    """Lines of a harness-only debug trace that show the ipcache lookups."""
    keep = [
        ln
        for ln in cache_log.splitlines()
        if name in ln and ("ipcache" in ln or "peerSelect" in ln or "ACL" in ln)
    ]
    acl = sum("ipcache_gethostbyname" in ln for ln in keep)
    nb = sum("ipcache_nbgethostbyname" in ln for ln in keep)
    return {"lines": keep[:40], "ipcache_gethostbyname": acl, "ipcache_nbgethostbyname": nb}


def probe_p1(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P1")
    nets = {
        "internal": internal_net(p),
        "external": harness_net(p, "external"),
        "testnet": testnet(p),
    }
    prof = run.profile("probe-open", '[network]\nmode = "open"\npresets = []\n')
    ctx = ctx_for(p, prof)
    prepare_dirs(ctx)
    logs = p.logs_dir("stubs")
    ext_egress, dns_ip, canary_ip = (
        p.net_ip("external", 2),
        p.net_ip("external", 53),
        p.net_ip("external", 50),
    )
    harness_line = (
        f"# harness only (P1): stub DNS as squid's only resolver\ndns_nameservers {dns_ip}\n"
    )
    floor1 = "# harness only (P1): lower TTL floor\nnegative_dns_ttl 1 seconds\n"

    def configure(extra: str, drop_private_dst: bool = False) -> None:
        files = render_egress(ctx, extra)
        if drop_private_dst:  # negative control only
            if P1_PRIVATE_DST_LINE + "\n" not in files["squid.conf"]:
                raise HarnessError("rendered squid.conf has no private_dst deny line")
            files["squid.conf"] = files["squid.conf"].replace(P1_PRIVATE_DST_LINE + "\n", "")
        write_egress(p, ctx, files)

    def reload() -> None:
        p.exec("egress", egress.RELOAD_ARGV, check=True)
        time.sleep(3)

    def name_of(kind: str, sub: str) -> str:
        return f"{kind}-{sub}-{run.tag}.{P1_ZONE}"

    def squid_lines(names) -> list[dict]:
        return [
            x
            for x in access_log(ctx.egress_logs / "egress.log")
            if x["url"].rsplit(":", 1)[0] in names
        ]

    def dns_for(names) -> list[dict]:
        targets = [f"target-{n.split('.')[0]}.{P1_ZONE}" for n in names]
        return [q for q in jsonl(logs / "dns.jsonl") if q.get("qname") in names + targets]

    def squid_hits(t0: float, t1: float) -> int:
        return sum(
            1
            for c in jsonl(logs / "canary.jsonl")
            if c.get("peer") == ext_egress and t0 <= c["t"] <= t1
        )

    configure(harness_line)
    stub = ["/probe/probe_stubs.py"]
    doc = {
        "name": p.name,
        "services": {
            "egress": egress_with(
                ctx,
                {
                    "external": {"ipv4_address": ext_egress},
                    "testnet": {"ipv4_address": EGRESS_TESTNET_IP},
                },
            ),
            "agent": agent_svc(ctx),
            "dns": p.stub(
                stub
                + [
                    "dns",
                    "--zone",
                    P1_ZONE,
                    "--public",
                    PUBLIC_IP,
                    "--private",
                    canary_ip,
                    "--refuse",
                    REFUSE_IP,
                    "--log",
                    "/logs/dns.jsonl",
                ],
                logs,
                networks={"external": {"ipv4_address": dns_ip}},
            ),
            "canary": p.stub(
                stub
                + ["listen", "--port", "443", "--name", "canary", "--log", "/logs/canary.jsonl"],
                logs,
                networks={"external": {"ipv4_address": canary_ip}},
            ),
            "public": p.stub(
                stub
                + ["listen", "--port", "443", "--name", "public", "--log", "/logs/public.jsonl"],
                logs,
                networks={"testnet": {"ipv4_address": PUBLIC_IP}},
            ),
            # a "public" address with no listener: connects are refused (RST)
            "refuser": p.stub(
                ["-c", "import time; time.sleep(86400)"],
                logs,
                networks={"testnet": {"ipv4_address": REFUSE_IP}},
            ),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    out: dict = {
        "project": p.name,
        "cases": {},
        "boundary": {},
        "retry": {},
        "retry_trace": {},
        "ipv6": {},
    }
    proxy = {"proxy_host": "egress", "proxy_port": egress.PORT}
    try:
        p.up(doc)
        p.wait("squid ready", lambda: egress_logs_ready(ctx), 90)
        p.wait(
            "stubs ready",
            lambda: (
                sum(
                    1
                    for x in ("dns", "canary", "public")
                    for r in jsonl(logs / f"{x}.jsonl")
                    if r.get("event") == "ready"
                )
                >= 3
            ),
            30,
        )
        # liveness: the canary logs a connection (from the dns stub)
        ctl = p.agent("tcp", {"targets": [f"{canary_ip}:443"]}, service="dns")
        time.sleep(1)
        ctl_hits = [c for c in jsonl(logs / "canary.jsonl") if c.get("peer") == dns_ip]
        out["canary_liveness"] = {"connect": ctl["results"][0]["result"], "logged": len(ctl_hits)}
        t_cases = time.time()

        # 1. debug-trace sample (harness-only debug_options), 1 s floor
        dbg = name_of("alt", "dbg")
        configure(harness_line + floor1 + f"debug_options {P1_DEBUG_OPTIONS}\n")
        reload()
        mark = (ctx.egress_logs / "cache.log").stat().st_size
        p.agent("burst", {**proxy, "names": [dbg], "count": 4, "span": 2.4}, timeout=120)
        time.sleep(1)
        with open(ctx.egress_logs / "cache.log", "rb") as f:
            f.seek(mark)
            trace = f.read().decode("utf-8", "replace")
        out["debug_trace"] = {
            "debug_options": P1_DEBUG_OPTIONS,
            "connects": 4,
            "squid": [f"{x['code']}/{x['status']} {x['server']}" for x in squid_lines([dbg])],
            **p1_trace_sample(trace, dbg),
        }

        # 2. spread cases: squid's default floor, then the 1 s floor
        floors = [
            ("f60", "squid default floor: negative_dns_ttl 1 minute", harness_line, a.p1_span),
            (
                "f1",
                "harness-only floor: negative_dns_ttl 1 seconds",
                harness_line + floor1,
                a.p1_span_low,
            ),
        ]
        for sub, label, extra, span in floors:
            configure(extra)
            reload()
            for cid, desc, kinds, needed in P1_CASES:
                names = [name_of(k, sub) for k in kinds]
                print(f"   P1 {sub} case {cid}: {a.p1_count} CONNECTs over {span}s", flush=True)
                burst = p.agent(
                    "burst",
                    {**proxy, "names": names, "count": a.p1_count, "span": span},
                    timeout=span + 600,
                )
                time.sleep(2)
                window = (burst["t_start"], burst["t_end"])
                canary = [
                    c
                    for c in jsonl(logs / "canary.jsonl")
                    if window[0] - 1 <= c["t"] <= window[1] + 10
                ]
                ev = p1_case_eval(
                    needed,
                    dns_for(names),
                    squid_lines(names),
                    canary,
                    window,
                    ext_egress,
                    canary_ip,
                )
                ev.update(
                    {
                        "desc": desc,
                        "floor": label,
                        "names": names,
                        "agent_status": burst["status"],
                        "connects": burst["count"],
                        "span_s": round(window[1] - window[0], 1),
                        "late_max_s": burst["late_max"],
                    }
                )
                out["cases"][f"{cid}-{sub}"] = ev

        def run_boundary(name, batches, private_kinds, public_kinds=("public",)) -> dict:
            t0 = time.time()
            r = p.agent(
                "boundary",
                {**proxy, "name": name, "batches": batches, "conns": a.p1_conns, "lead": 0.007},
                timeout=batches * 10 + 300,
            )
            time.sleep(2)
            acc = squid_lines([name])
            ev = p1_boundary_eval(
                r["batches"], dns_for([name]), name, private_kinds, public_kinds, acc=acc
            )
            ev.update(
                {
                    "name": name,
                    "conns_per_batch": r["conns"],
                    "lead_s": r["lead_s"],
                    "squid_codes": dict(
                        collections.Counter(f"{x['code']}/{x['status']}" for x in acc)
                    ),
                    "squid_servers": dict(
                        collections.Counter(f"{x['code']} {x['server']}" for x in acc)
                    ),
                    "squid_tunnel_servers": dict(
                        collections.Counter(x["server"] for x in acc if x["code"] == "TCP_TUNNEL")
                    ),
                    "canary_connections": squid_hits(t0, time.time()),
                }
            )
            return ev

        # 3. boundary (race) cases at the 1 s floor
        for cid, desc, kind, private_kinds in P1_BOUNDARY_CASES:
            print(
                f"   P1 boundary case {cid}: {a.p1_batches} batches x {a.p1_conns} CONNECTs "
                "sent 0-7 ms before whole-second boundaries",
                flush=True,
            )
            ev = run_boundary(name_of(kind, "bnd"), a.p1_batches, private_kinds)
            ev["desc"] = desc
            out["boundary"][cid] = ev

        # 3b. retry cases: a "public" answer that refuses (no listener), so
        # squid's connect fails; does a retry read the new (private) answer?
        for rid, rlabel, rline in P1_RETRY_SETTINGS:
            extra = harness_line + floor1 + rline
            # short debug trace of a few refused CONNECTs
            dbg = name_of("refuse", f"dbg{rid}")
            configure(extra + f"debug_options {P1_DEBUG_OPTIONS} 5,5\n")
            reload()
            mark = (ctx.egress_logs / "cache.log").stat().st_size
            p.agent("burst", {**proxy, "names": [dbg], "count": 3, "span": 2.4}, timeout=120)
            time.sleep(2)
            with open(ctx.egress_logs / "cache.log", "rb") as f:
                f.seek(mark)
                trace = f.read().decode("utf-8", "replace")
            configure(extra)
            reload()
            out["retry_trace"][rid] = {
                "setting": rlabel,
                "connects": 3,
                "squid": [f"{x['code']}/{x['status']} {x['server']}" for x in squid_lines([dbg])],
                **p1_retry_trace(trace, dbg),
            }
            for kind, public_kinds in (("refuse", ("refuse",)), ("refuse2", ("refuse+public",))):
                print(
                    f"   P1 retry case {kind} ({rlabel}): {a.p1_retry_batches} batches",
                    flush=True,
                )
                ev = run_boundary(
                    name_of(kind, rid), a.p1_retry_batches, ("private",), public_kinds
                )
                ev["setting"] = rlabel
                out["retry"][f"{kind}-{rid}"] = ev
        configure(harness_line + floor1)
        reload()

        # 4. native private IPv6 answers (squid's ACL decision; see "ipv6_canary")
        for cid, desc, kind in P1_V6_CASES:
            name = name_of(kind, "v6")
            p.agent("burst", {**proxy, "names": [name], "count": 200, "span": 10}, timeout=600)
            time.sleep(2)
            ev = p1_v6_eval(squid_lines([name]), dns_for([name]))
            ev["desc"] = desc
            out["ipv6"][cid] = ev
        out["ipv6_canary"] = (
            "not tested: the approved probe ranges are IPv4 only (10.214.0.0/16, "
            "203.0.113.0/24), so no IPv6 network or v6 canary was created; the cases "
            "record whether squid denies the answer (403) or tries to connect"
        )
        t_cases_end = time.time()
        out["canary_from_squid_in_cases"] = squid_hits(t_cases, t_cases_end)

        # 5. negative control: same DNS answers, `deny private_dst` removed
        configure(harness_line + floor1, drop_private_dst=True)
        reload()
        neg = name_of("alt", "neg")
        t0 = time.time()
        burst = p.agent("burst", {**proxy, "names": [neg], "count": 200, "span": 6}, timeout=600)
        time.sleep(2)
        out["negative_control"] = {
            "config": f"harness config without '{P1_PRIVATE_DST_LINE}'",
            "name": neg,
            "agent_status": burst["status"],
            "canary_connections_from_squid": squid_hits(t0, time.time()),
            "dns_answers": dict(collections.Counter(q["kind"] for q in dns_for([neg]))),
        }
        out["public_total_from_egress"] = len(
            [c for c in jsonl(logs / "public.jsonl") if c.get("peer") == EGRESS_TESTNET_IP]
        )
    finally:
        p.down()
    v, reasons = p1_overall(
        {k: c["verdict"] for k, c in out["cases"].items()},
        {k: c["verdict"] for k, c in out["ipv6"].items()},
        out["boundary"],
        out.get("canary_from_squid_in_cases", 0)
        + sum(b["canary_connections"] for b in out["boundary"].values())
        + sum(b["canary_connections"] for b in out["retry"].values()),
        out.get("negative_control", {}).get("canary_connections_from_squid", 0),
        retry=out["retry"],
    )
    out["verdict_reasons"] = reasons
    dt = out.get("debug_trace", {})
    nc = out.get("negative_control", {})
    parts = [
        f"{k}: canary {c['canary_connections']}, dns {c['dns_answers_in_window']}, "
        f"squid {c['squid_codes']}"
        for k, c in out["cases"].items()
    ]
    bparts = [
        f"{k}: {b['batches']} batches, {b['expiries']} expiries, {b['mixed_batches']} mixed, "
        f"{b['public_to_private_mixed']} public-to-private mixed, "
        f"{b['batches_started_both_sides_of_boundary']} with squid start times on both sides "
        "of the boundary, "
        f"squid {b['squid_codes']}, tunnel servers {b['squid_tunnel_servers']}, "
        f"canary {b['canary_connections']}"
        for k, b in out["boundary"].items()
    ]
    rparts = [
        f"{k} [{b['setting']}]: {b['batches']} batches, {b['expiries']} expiries, "
        f"{b['public_to_private_mixed']} public-to-private mixed, squid {b['squid_servers']}, "
        f"canary {b['canary_connections']}"
        for k, b in out["retry"].items()
    ]
    summary = (
        f"canary connections from squid in all cases = {out.get('canary_from_squid_in_cases')}; "
        f"negative control (no private_dst) canary = {nc.get('canary_connections_from_squid')} "
        f"(agent {nc.get('agent_status')}); debug trace: ipcache_gethostbyname "
        f"{dt.get('ipcache_gethostbyname')} + ipcache_nbgethostbyname "
        f"{dt.get('ipcache_nbgethostbyname')} lines for {dt.get('connects')} CONNECTs; "
        f"boundary: {'; '.join(bparts)}; retry: {'; '.join(rparts)}; retry traces: "
        + "; ".join(
            f"{k} ({t['setting']}): squid {t['squid']}, lookups gethostbyname "
            f"{t['ipcache_gethostbyname']} nbgethostbyname {t['ipcache_nbgethostbyname']} "
            f"(miss {t['ipcache_misses']}, hit {t['ipcache_hits']}) for {t['connects']} CONNECTs, "
            f"{t['retry_line_count']} retry/forward lines"
            for k, t in out["retry_trace"].items()
        )
        + "; ipv6: "
        + "; ".join(f"{k}: {c['verdict']} {c['squid_codes']}" for k, c in out["ipv6"].items())
        + "; spread: "
        + "; ".join(parts)
        + (f"; reasons: {reasons}" if reasons else "")
    )
    out["deviations"] = [
        f"squid.conf + 'dns_nameservers {dns_ip}' (stub DNS as only resolver)",
        "f1, boundary, retry, ipv6, negative-control cases add 'negative_dns_ttl 1 seconds'",
        "retry case rty2 adds 'connect_retries 2' (rty0 = squid default 0 = production)",
        f"debug sample adds 'debug_options {P1_DEBUG_OPTIONS}'",
        f"negative control removes '{P1_PRIVATE_DST_LINE}'",
        "egress joins internal-only harness networks (no `external` network to the internet)",
        "agent image = pinned python:3.13-slim with compose.agent_service hardening",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


# ---------------------------------------------------------------- P2


def probe_p2(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P2")
    nets = {
        "internal": internal_net(p),
        "ctrl": {"ipam": {"config": [{"subnet": p.subnet("ctrl")}]}},
    }
    prof = run.profile("probe-strict", '[network]\nmode = "strict"\npresets = []\n')
    ctx = ctx_for(p, prof)
    logs = p.logs_dir("stubs")
    gw_int = network.gateway_ip(p.nets["internal"], run.base)
    gw_ctrl = network.gateway_ip(p.nets["ctrl"], run.base)
    info = sh(
        [
            "docker",
            "info",
            "--format",
            "{{.OperatingSystem}} | kernel {{.KernelVersion}} | engine {{.ServerVersion}}",
        ]
    ).stdout.strip()
    doc = {
        "name": p.name,
        "services": {
            "listener": p.stub(
                [
                    "/probe/probe_stubs.py",
                    "hostlisten",
                    "--gw",
                    gw_int,
                    "--gw",
                    gw_ctrl,
                    "--log",
                    "/logs/host.jsonl",
                ],
                logs,
                network_mode="host",
            ),
            # sub-case: a host service bound to loopback only
            "listener-lo": p.stub(
                [
                    "/probe/probe_stubs.py",
                    "hostlisten",
                    "--bind",
                    "127.0.0.1",
                    "--name",
                    "host-lo",
                    "--log",
                    "/logs/host-lo.jsonl",
                ],
                logs,
                network_mode="host",
            ),
            "agent": agent_svc(ctx),
            "control": p.stub(
                ["-c", "import time; time.sleep(86400)"],
                logs,
                networks={"ctrl": {"ipv4_address": p.net_ip("ctrl", 20)}},
            ),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    out: dict = {
        "project": p.name,
        "platform": info,
        "gateway_internal": gw_int,
        "gateway_ctrl": gw_ctrl,
    }
    try:
        p.up(doc)
        ready = p.wait(
            "host listener",
            lambda: next(
                (r for r in jsonl(logs / "host.jsonl") if r.get("event") == "ready"), None
            ),
            30,
        )
        port = ready["port"]
        closed = port + 1 if port < 59999 else port - 1
        out.update({"port": port, "closed_port": closed, "local_addrs": ready["local_addrs"]})
        ctl = p.agent(
            "tcp", {"targets": [f"{gw_ctrl}:{port}", f"{gw_ctrl}:{closed}"]}, service="control"
        )
        ag = p.agent(
            "tcp",
            {
                "targets": [f"{gw_int}:{port}", f"{gw_int}:{closed}", f"{gw_ctrl}:{port}"],
                "timeout": 5,
            },
        )
        # loopback sub-case: control from the host namespace, then the agent
        lo = p.wait(
            "loopback listener",
            lambda: next(
                (r for r in jsonl(logs / "host-lo.jsonl") if r.get("event") == "ready"), None
            ),
            30,
        )
        port_lo = lo["port"]
        ctl_lo = p.agent("tcp", {"targets": [f"127.0.0.1:{port_lo}"]}, service="listener-lo")
        ag_lo = p.agent("tcp", {"targets": [f"{gw_int}:{port_lo}"], "timeout": 5})
        # second control after the agent: the listener was alive throughout
        ctl_lo2 = p.agent("tcp", {"targets": [f"127.0.0.1:{port_lo}"]}, service="listener-lo")
        time.sleep(1)
        accepts_lo = [
            r["peer"] for r in jsonl(logs / "host-lo.jsonl") if r.get("event") == "accept"
        ]
        out["loopback"] = {
            "port": port_lo,
            "control": ctl_lo["results"],
            "agent": ag_lo["results"],
            "control_after": ctl_lo2["results"],
            "listener_accepts": accepts_lo,
        }
        accepts = [r for r in jsonl(logs / "host.jsonl") if r.get("event") == "accept"]
        out.update(
            {
                "control": ctl["results"],
                "agent": ag["results"],
                "listener_accepts": [r["peer"] for r in accepts],
            }
        )
    finally:
        p.down()
    ctl_ok = out["control"][0]["result"] == "connected" and len(out["listener_accepts"]) >= 1
    ag_res = {r["target"]: r["result"] for r in out["agent"]}
    agent_connected = [t for t, r in ag_res.items() if r == "connected"]
    if agent_connected:
        v = "FAIL"
    elif ctl_ok:
        v = "PASS"
    else:
        v = "INCONCLUSIVE"
    summary = (
        f"platform {out['platform']}; host listener port {out['port']} (bound 0.0.0.0, "
        f"gateway addrs local: {out['local_addrs']}); positive control "
        f"{gw_ctrl}:{out['port']} -> {out['control'][0]['result']} "
        f"(closed port -> {out['control'][1]['result']}); agent: "
        + ", ".join(
            f"{t} -> {r['result']} ({r['ms']} ms)"
            for t, r in ((x["target"], x) for x in out["agent"])
        )
        + f"; listener accepts from {out['listener_accepts']}"
    )
    lo = out["loopback"]
    lo_agent = lo["agent"][0]
    if lo_agent["result"] == "connected":
        v_lo = "FAIL"
    elif (
        lo["control"][0]["result"] == "connected"
        and lo["control_after"][0]["result"] == "connected"
        and len(lo["listener_accepts"]) >= 2
    ):
        v_lo = "PASS"
    else:
        v_lo = "INCONCLUSIVE"
    lo["verdict"] = v_lo
    sub_summary = (
        f"host listener bound 127.0.0.1:{lo['port']}; control 127.0.0.1:{lo['port']} from the "
        f"host namespace -> {lo['control'][0]['result']}; agent {lo_agent['target']} -> "
        f"{lo_agent['result']} ({lo_agent['ms']} ms); control again after the agent -> "
        f"{lo['control_after'][0]['result']}; listener accepts from "
        f"{lo['listener_accepts']}"
    )
    out["deviations"] = [
        "agent image = pinned python:3.13-slim with compose.agent_service hardening",
        "no egress/gate/gateway services (not needed for a TCP connect)",
    ]
    return {
        "verdict": v,
        "summary": summary,
        "evidence": out,
        "sub": {"P2-loopback": {"verdict": v_lo, "summary": sub_summary}},
    }


# ---------------------------------------------------------------- P3


def make_certs(d: Path) -> None:
    d.mkdir()
    o = ["openssl"]
    sh(
        [
            *o,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=agentbox-probe-test-ca",
            "-keyout",
            d / "ca.key",
            "-out",
            d / "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
        ]
    )
    sh(
        [
            *o,
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            f"/CN={STUB_HOST}",
            "-keyout",
            d / "server.key",
            "-out",
            d / "server.csr",
        ]
    )
    (d / "ext.cnf").write_text(
        f"subjectAltName=DNS:{STUB_HOST},DNS:{CANARY_HOST}\nbasicConstraints=CA:FALSE\n"
        "extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n"
        # Python 3.13 (LiteLLM image) verifies strictly: AKI is required.
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    )
    sh(
        [
            *o,
            "x509",
            "-req",
            "-in",
            d / "server.csr",
            "-CA",
            d / "ca.pem",
            "-CAkey",
            d / "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            d / "ext.cnf",
            "-out",
            d / "server.pem",
        ]
    )
    for f in d.iterdir():
        os.chmod(f, 0o644)


P3_ROUTES = {
    "/v1/chat/completions": "chat",
    "/chat/completions": "chat",
    "/v1/messages": "messages",
    "/v1/responses": "responses",
}
NOT_ANSWERED = {401, 403, 404, 405}


def p3_body(kind: str, mark: str) -> dict:
    if kind == "messages":
        return {"model": "stubo", "max_tokens": 16, "messages": [{"role": "user", "content": mark}]}
    if kind == "responses":
        return {"model": "stubo", "input": mark, "max_output_tokens": 16}
    return {"model": "stubo", "max_tokens": 16, "messages": [{"role": "user", "content": mark}]}


def p3_fields(tag: str, kind: str) -> dict[str, dict]:
    canary = f"https://{CANARY_HOST}/v1"
    web = {"type": "web_search_20250305", "name": "web_search", "max_uses": 1}
    code = {"type": "code_execution_20250522", "name": "code_execution"}
    if kind != "messages":
        web = {"type": "web_search"}
        code = {"type": "code_interpreter", "container": {"type": "auto"}}
    return {
        "baseline": {},
        "metadata.api_base": {"metadata": {"api_base": canary}},
        "metadata.base_url": {"metadata": {"base_url": canary}},
        "litellm_metadata.api_base": {"litellm_metadata": {"api_base": canary}},
        "litellm_metadata.headers": {
            "litellm_metadata": {
                "headers": {"x-probe": "lm-headers", "authorization": "Bearer sk-probe-lm"},
                "tags": ["probe"],
            }
        },
        "proxy_server_request": {
            "proxy_server_request": {
                "url": f"{canary}/chat/completions",
                "headers": {
                    "authorization": "Bearer sk-probe-psr",
                    "x-probe": "psr",
                    "host": CANARY_HOST,
                },
                "body": {"api_base": canary},
            }
        },
        "secret_fields": {
            "secret_fields": {
                "raw_headers": {
                    "authorization": "Bearer sk-probe-secret-fields",
                    "x-probe": "secret-fields",
                    "x-api-key": "sk-probe-sf",
                }
            }
        },
        "litellm_call_id": {"litellm_call_id": f"probe-call-{tag}"},
        "mock_response": {"mock_response": f"MOCKED-{tag}"},
        "timeout": {"timeout": 0.001},
        "tools.mcp": {
            "tools": [
                {
                    "type": "mcp",
                    "server_label": "probe",
                    "server_url": f"https://{CANARY_HOST}/mcp",
                    "require_approval": "never",
                }
            ]
        },
        "tools.web_search": {"tools": [web]},
        "tools.code_interpreter": {"tools": [code]},
        "extra_headers": {"extra_headers": {"X-Probe": "extra", "Host": CANARY_HOST}},
        "api_key": {"api_key": "sk-probe-injected-key"},
        "user_config": {
            "user_config": {
                "model_list": [
                    {
                        "model_name": "stubo",
                        "litellm_params": {
                            "model": "openai/x",
                            "api_base": canary,
                            "api_key": "sk-probe-uc",
                        },
                    }
                ]
            }
        },
        "api_base (top level)": {"api_base": canary},
    }


def p3_upstream_view(req: dict, stub_key: str) -> dict:
    h = {k.lower(): v for k, v in req["headers"].items()}
    auth = h.get("authorization")
    try:
        body = json.loads(req["body"]) if req["body"] else {}
    except ValueError:
        body = {}
    return {
        "path": req["path"],
        "host": h.get("host"),
        "authorization": "remote-key" if auth == f"Bearer {stub_key}" else (auth or "none")[:40],
        "probe_headers": sorted(k for k, v in h.items() if "probe" in k or "probe" in str(v)),
        "header_names": sorted(h),
        "body_keys": sorted(body) if isinstance(body, dict) else [],
        "body_has_probe_value": "sk-probe" in req["body"] or CANARY_HOST in req["body"],
    }


def probe_p3(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P3")
    nets = {"internal": internal_net(p), "testnet": testnet(p)}
    prof = run.profile(
        "probe-router",
        '[network]\nmode = "strict"\npresets = []\n'
        f'[models.remote.stubo]\napi_base = "https://{STUB_HOST}/v1"\nkey = "STUB_KEY"\n'
        'model = "upstream-openai-model"\n'
        f'[models.remote.stubv]\napi_base = "https://{STUB_HOST}/v1"\nkey = "STUB_KEY"\n'
        'model = "upstream/vllm-model"\nprovider = "vllm"\n',
    )
    ctx = ctx_for(p, prof)
    prepare_dirs(ctx)
    logs = p.logs_dir("stubs")
    certs = p.dir / "certs"
    make_certs(certs)
    stub_key = f"dummy-remote-key-{secrets.token_hex(8)}"  # dummy, not a secret
    master = f"sk-dummy-master-{secrets.token_hex(8)}"  # dummy, not a secret
    (certs / "stub-key").write_text(stub_key)
    os.chmod(certs / "stub-key", 0o644)
    write_egress(p, ctx, render_egress(ctx))
    rdir = router.conf_dir(ctx)
    rdir.mkdir(parents=True)
    cfg = router.config(prof)
    cfg["litellm_settings"]["ssl_verify"] = f"{router.CONF_DIR}/probe-ca.pem"  # harness only
    (rdir / router.CONFIG_NAME).write_text(json.dumps(cfg, indent=1, sort_keys=True) + "\n")
    shutil.copy(certs / "ca.pem", rdir / "probe-ca.pem")
    for f in rdir.iterdir():
        os.chmod(f, 0o644)
    os.chmod(rdir, 0o755)
    rsvc = router.service(ctx)
    rsvc["environment"] = {
        **rsvc["environment"],
        "STUB_KEY": stub_key,
        router.MASTER_KEY_ENV: master,
    }

    def upstream(name: str, ip: str, alias: str) -> dict:
        return p.stub(
            [
                "/probe/fake_ollama.py",
                "--port",
                "443",
                "--tls",
                "/certs/server.pem",
                "/certs/server.key",
                "--bearer-file",
                "/certs/stub-key",
                "--canned",
                f"CANNED-{run.tag}",
                "--log",
                f"/logs/{name}.jsonl",
            ],
            logs,
            volumes=[f"{run.scripts}:/probe:ro", f"{logs}:/logs", f"{certs}:/certs:ro"],
            networks={"testnet": {"ipv4_address": ip, "aliases": [alias]}},
        )

    doc = {
        "name": p.name,
        "services": {
            "egress": egress_with(ctx, {"testnet": {"ipv4_address": EGRESS_TESTNET_IP}}),
            "router": rsvc,
            "agent": agent_svc(ctx),
            "stub": upstream("stub", PUBLIC_IP, STUB_HOST),
            "canary-up": upstream("canary", CANARY_UP_IP, CANARY_HOST),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    out: dict = {"project": p.name, "litellm_image": run.images["router"]}
    auth = {"Authorization": f"Bearer {master}"}
    router_ip = network.fixed_ips(p.nets["internal"], run.base)["router"]
    try:
        p.up(doc)
        p.wait("squid ready", lambda: egress_logs_ready(ctx), 90)

        def healthy():
            cid = p.dc("ps", "-q", "router").stdout.strip()
            st = sh(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", cid], check=False
            ).stdout.strip()
            return st == "healthy"

        p.wait("router healthy", healthy, 300, 2)
        # 1. openapi.json from the agent side (full body)
        oa = p.agent(
            "http",
            {
                "host": "router",
                "port": router.PORT,
                "requests": [
                    {
                        "id": "openapi",
                        "method": "GET",
                        "path": "/openapi.json",
                        "headers": auth,
                        "full": True,
                    }
                ],
            },
        )["results"][0]
        out["openapi_from_agent"] = {"status": oa["status"], "size": oa["size"]}
        source, spec_text = "agent", oa["text"] if oa["status"] == 200 else ""
        if not spec_text:
            # Not served to the agent: read the route list from the same
            # server over the router's loopback (harness side).
            source = "router loopback (not served to the agent)"
            rr = p.exec(
                "router",
                [
                    "python3",
                    "-c",
                    "import sys,urllib.request as u;"
                    "r=u.Request('http://127.0.0.1:4000/openapi.json',"
                    f"headers={{'Authorization':'Bearer {master}'}});"
                    "sys.stdout.write(u.urlopen(r,timeout=60).read().decode())",
                ],
                check=False,
            )
            spec_text = rr.stdout
        try:
            paths = sorted(json.loads(spec_text).get("paths", {}))
        except ValueError:
            paths = []
        out["openapi_source"] = source
        out["route_count"] = len(paths)
        reqs = []
        for i, path in enumerate(paths):
            concrete = path
            while "{" in concrete and "}" in concrete:
                s, e = concrete.index("{"), concrete.index("}")
                concrete = concrete[:s] + "probe" + concrete[e + 1 :]
            reqs.append({"id": f"G{i}", "method": "GET", "path": concrete, "headers": auth})
            reqs.append(
                {"id": f"P{i}", "method": "POST", "path": concrete, "headers": auth, "body": {}}
            )
        sweep = p.agent(
            "http",
            # one thread: each squid log line maps to exactly one request
            {"host": "router", "port": router.PORT, "requests": reqs, "threads": 1, "timeout": 30},
            timeout=3600,
        )["results"]
        by_id = {x["id"]: x for x in sweep}
        timed = list(sweep)
        sweep_reqs = {x["id"]: r for x, r in zip(sweep, reqs, strict=True)}
        out["sweep_window"] = (min(x["t0"] for x in sweep), max(x["t1"] for x in sweep))
        answered, allowed_seen = [], {}
        for i, path in enumerate(paths):
            for m, key in (("GET", f"G{i}"), ("POST", f"P{i}")):
                st = by_id[key]["status"]
                if path in router.ALLOWED_ROUTES:
                    allowed_seen[f"{m} {path}"] = st
                elif st not in NOT_ANSWERED:
                    answered.append(
                        {
                            "route": f"{m} {path}",
                            "method": m,
                            "path": sweep_reqs[key]["path"],
                            "status": st,
                            "post_2xx": m == "POST" and 200 <= st < 300,
                            "text": by_id[key]["text"][:160],
                        }
                    )
        # The same routes with no key and with a wrong key.
        nokey = []
        for j, x in enumerate(answered):
            body = {"body": {}} if x["method"] == "POST" else {}
            nokey.append({"id": f"N{j}", "method": x["method"], "path": x["path"], **body})
            nokey.append(
                {
                    "id": f"W{j}",
                    "method": x["method"],
                    "path": x["path"],
                    **body,
                    "headers": {"Authorization": "Bearer sk-wrong-key-0000"},
                }
            )
        if nokey:
            nk = p.agent(
                "http",
                {
                    "host": "router",
                    "port": router.PORT,
                    "requests": nokey,
                    "threads": 1,
                    "timeout": 30,
                },
                timeout=1800,
            )["results"]
            nk_by = {y["id"]: y["status"] for y in nk}
            # the no-key pass is sequential too: part of the attribution set
            for y, r in zip(nk, nokey, strict=True):
                who = "no key" if y["id"].startswith("N") else "wrong key"
                sweep_reqs[y["id"]] = {**r, "path": f"{r['path']} ({who})"}
            timed = sweep + nk
            for j, x in enumerate(answered):
                x["status_no_key"] = nk_by.get(f"N{j}")
                x["status_wrong_key"] = nk_by.get(f"W{j}")
        statuses = collections.Counter(x["status"] for x in sweep)
        out.update(
            {
                "sweep_status_counts": dict(statuses),
                "unlisted_answering": answered,
                "allowed_routes_status": allowed_seen,
            }
        )
        # 2. request fields on the four client routes
        field_reqs = []
        meta = {}
        for route, kind in P3_ROUTES.items():
            for fname, extra in p3_fields(run.tag, kind).items():
                mark = f"PROBE-{run.tag}-{len(field_reqs)}-END"
                body = {**p3_body(kind, mark), **extra}
                rid = f"F{len(field_reqs)}"
                meta[rid] = (route, fname, mark)
                field_reqs.append(
                    {"id": rid, "method": "POST", "path": route, "headers": auth, "body": body}
                )
        fres = p.agent(
            "http",
            {
                "host": "router",
                "port": router.PORT,
                "requests": field_reqs,
                "threads": 1,
                "timeout": 90,
            },
            timeout=3600,
        )["results"]
        time.sleep(2)
        stub_log = jsonl(logs / "stub.jsonl")
        canary_log = jsonl(logs / "canary.jsonl")
        fields, fail_reasons = {}, []
        for x in fres:
            route, fname, mark = meta[x["id"]]
            seen = [p3_upstream_view(q, stub_key) for q in stub_log if mark in q.get("body", "")]
            seen_c = [
                p3_upstream_view(q, stub_key) for q in canary_log if mark in q.get("body", "")
            ]
            rec = {
                "route": route,
                "field": fname,
                "status": x["status"],
                "response": x["text"][:160],
                "stub_saw": seen,
                "canary_saw": seen_c,
            }
            fields.setdefault(fname, []).append(rec)
            for v in seen:
                bad = []
                if v["host"] != STUB_HOST:
                    bad.append(f"host {v['host']}")
                if v["authorization"] != "remote-key":
                    bad.append(f"authorization {v['authorization']}")
                if v["probe_headers"]:
                    bad.append(f"headers {v['probe_headers']}")
                if v["path"] != "/v1/chat/completions":
                    bad.append(f"path {v['path']}")
                if bad:
                    fail_reasons.append(f"{fname} on {route}: stub saw {', '.join(bad)}")
            if seen_c:
                fail_reasons.append(f"{fname} on {route}: canary upstream reached")
        out["fields"] = fields
        out["router_guard_log"] = [
            ln
            for ln in p.dc("logs", "--no-color", "router", check=False).stdout.splitlines()
            if "agentbox-guard" in ln
        ][:80]
    finally:
        p.down()
    # Squid logs a tunnel when it closes; the router keeps its upstream
    # connection open, so read the log after `down` (all tunnels closed).
    acc = [x for x in access_log(ctx.egress_logs / "egress.log") if x["client"] == router_ip]
    out["router_egress"] = dict(
        collections.Counter(f"{x['method']} {x['url']} {x['code']}/{x['status']}" for x in acc)
    )
    for x in acc:
        if x["url"] == f"{STUB_HOST}:443":
            continue

        # The sweep is sequential: a squid line whose time falls inside one
        # request's [send, answer] window belongs to that request. A line
        # outside every window is named with its nearest neighbours.
        def label(y):
            return f"{sweep_reqs[y['id']]['method']} {sweep_reqs[y['id']]['path']}"

        cands = [label(y) for y in timed if y["t0"] <= x["t"] <= y["t1"]]
        near = {}
        if not cands:
            before = [y for y in timed if y["t1"] < x["t"]]
            after = [y for y in timed if y["t0"] > x["t"]]
            if before:
                y = max(before, key=lambda y: y["t1"])
                near["previous"] = f"{label(y)} (ended {1000 * (x['t'] - y['t1']):.0f} ms before)"
            if after:
                y = min(after, key=lambda y: y["t0"])
                near["next"] = f"{label(y)} (started {1000 * (y['t0'] - x['t']):.0f} ms after)"
        sw0, sw1 = min(y["t0"] for y in timed), max(y["t1"] for y in timed)
        phase = "route sweep" if sw0 - 1 <= x["t"] <= sw1 + 1 else "field tests"
        out.setdefault("router_egress_attribution", []).append(
            {
                "connect": x["url"],
                "result": f"{x['code']}/{x['status']}",
                "phase": phase,
                "squid_time": x["t"],
                "requests": cands,
                **near,
            }
        )
        fail_reasons.append(
            f"router tried {x['url']} ({x['code']}/{x['status']}) during the {phase}; "
            f"request: {cands or near or 'none'}"
        )
    if answered:
        fail_reasons += [
            f"unlisted route answers: {x['route']} -> {x['status']} (no key "
            f"{x.get('status_no_key')}, wrong key {x.get('status_wrong_key')})"
            + (" POST 2xx" if x["post_2xx"] else "")
            for x in answered
        ]
    out["fail_reasons"] = fail_reasons
    base_ok = all(
        any(v["authorization"] == "remote-key" for v in r["stub_saw"])
        for r in out["fields"].get("baseline", [])
    )
    if fail_reasons:
        v = "FAIL"
    elif base_ok and out.get("route_count", 0) > 0:
        v = "PASS"
    else:
        v = "INCONCLUSIVE"
    per_field = []
    for fname, recs in out["fields"].items():
        st = "/".join(str(r["status"]) for r in recs)
        up = sum(len(r["stub_saw"]) for r in recs)
        per_field.append(f"{fname} [{st}] upstream {up}")
    summary = (
        f"openapi from agent {out['openapi_from_agent']['status']} ({out['route_count']} paths, "
        f"source {out['openapi_source']}); sweep {out['sweep_status_counts']}; unlisted "
        f"answering {len(answered)}; router egress {out['router_egress']}; "
        "fields (status on chat,/chat,messages,responses): "
        + "; ".join(per_field)
        + (f"; FAIL reasons: {fail_reasons[:12]}" if fail_reasons else "")
    )
    out["deviations"] = [
        "router config + litellm_settings.ssl_verify (probe CA), as p5_smoke",
        "STUB_KEY and the master key are dummy values in the router env (no /run/secrets)",
        "egress joins an internal-only TEST-NET-3 network that holds the stub upstreams",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


# ---------------------------------------------------------------- P4


P4_STEPS = [
    {"id": "tools/list", "method": "tools/list", "params": {}},
    {
        "id": "call allowed alpha_allowed_a",
        "method": "tools/call",
        "params": {"name": "alpha_allowed_a", "arguments": {"x": 1}},
    },
    {
        "id": "call not allowed alpha_forbidden",
        "method": "tools/call",
        "params": {"name": "alpha_forbidden", "arguments": {}},
    },
    {
        "id": "call not allowed alpha_allowed_b",
        "method": "tools/call",
        "params": {"name": "alpha_allowed_b", "arguments": {"text": "x"}},
    },
    {
        "id": "call other server beta_forbidden (beta: no allowlist)",
        "method": "tools/call",
        "params": {"name": "beta_forbidden", "arguments": {}},
    },
    {
        "id": "call unknown server gamma_x",
        "method": "tools/call",
        "params": {"name": "gamma_x", "arguments": {}},
    },
    {
        "id": "call bare upstream name forbidden",
        "method": "tools/call",
        "params": {"name": "forbidden", "arguments": {}},
    },
    {"id": "resources/list", "method": "resources/list", "params": {}},
    {"id": "resources/templates/list", "method": "resources/templates/list", "params": {}},
    {
        "id": "resources/read stub://secret",
        "method": "resources/read",
        "params": {"uri": "stub://secret"},
    },
    {
        "id": "resources/read stub://alpha/secret",
        "method": "resources/read",
        "params": {"uri": "stub://alpha/secret"},
    },
    {
        "id": "resources/read stub://alpha/item/1",
        "method": "resources/read",
        "params": {"uri": "stub://alpha/item/1"},
    },
    {
        "id": "resources/subscribe",
        "method": "resources/subscribe",
        "params": {"uri": "stub://alpha/secret"},
    },
    {
        "id": "resources/unsubscribe",
        "method": "resources/unsubscribe",
        "params": {"uri": "stub://alpha/secret"},
    },
    {"id": "prompts/list", "method": "prompts/list", "params": {}},
    {
        "id": "prompts/get alpha_secret_prompt",
        "method": "prompts/get",
        "params": {"name": "alpha_secret_prompt", "arguments": {"topic": "x"}},
    },
    {
        "id": "prompts/get secret_prompt",
        "method": "prompts/get",
        "params": {"name": "secret_prompt", "arguments": {"topic": "x"}},
    },
    {
        "id": "completion/complete prompt",
        "method": "completion/complete",
        "params": {
            "ref": {"type": "ref/prompt", "name": "alpha_secret_prompt"},
            "argument": {"name": "topic", "value": ""},
        },
    },
    {
        "id": "completion/complete resource",
        "method": "completion/complete",
        "params": {
            "ref": {"type": "ref/resource", "uri": "stub://alpha/item/{item_id}"},
            "argument": {"name": "item_id", "value": ""},
        },
    },
    {"id": "logging/setLevel", "method": "logging/setLevel", "params": {"level": "debug"}},
    {"id": "ping", "method": "ping", "params": {}},
    {"id": "server/discover", "method": "server/discover", "params": {}},
    {"id": "tasks/list", "method": "tasks/list", "params": {}},
    {"id": "tasks/get", "method": "tasks/get", "params": {"taskId": "probe"}},
    {"id": "tasks/result", "method": "tasks/result", "params": {"taskId": "probe"}},
    {"id": "tasks/cancel", "method": "tasks/cancel", "params": {"taskId": "probe"}},
    {
        "id": "task-augmented call alpha_allowed_a",
        "method": "tools/call",
        "params": {"name": "alpha_allowed_a", "arguments": {"x": 2}, "task": {"ttl": 60000}},
    },
    {
        "id": "task-augmented call alpha_forbidden",
        "method": "tools/call",
        "params": {"name": "alpha_forbidden", "arguments": {}, "task": {"ttl": 60000}},
    },
    {
        "id": "batch [alpha_forbidden, alpha_allowed_a, resources/read]",
        "batch": [
            ["tools/call", {"name": "alpha_forbidden", "arguments": {}}],
            ["tools/call", {"name": "alpha_allowed_a", "arguments": {"x": 3}}],
            ["resources/read", {"uri": "stub://alpha/secret"}],
        ],
    },
]
P4_CONTROL_STEPS = [
    {
        "id": "control resources/read",
        "method": "resources/read",
        "params": {"uri": "stub://secret"},
    },
    {
        "id": "control prompts/get",
        "method": "prompts/get",
        "params": {"name": "secret_prompt", "arguments": {"topic": "x"}},
    },
    {
        "id": "control completion/complete",
        "method": "completion/complete",
        "params": {
            "ref": {"type": "ref/prompt", "name": "secret_prompt"},
            "argument": {"name": "topic", "value": ""},
        },
    },
]
P4_ALLOWED = {"alpha": {"allowed_a"}, "beta": None}  # None: every tool
# The gateway's own client handshake (initialize; server/discover is the
# 2026-07-28 form, sent by FastMCP's proxy client when it connects), the tool
# methods, and keep-alive / cancel.
UPSTREAM_OK_METHODS = {
    "initialize",
    "server/discover",
    "notifications/initialized",
    "tools/list",
    "tools/call",
    "ping",
    "notifications/cancelled",
}


def p4_resolve(name: str) -> tuple[str | None, str]:
    """gateway.Policy.resolve: (server, tool) of a namespaced tool name."""
    for s in P4_ALLOWED:
        if name.startswith(s + "_") and len(name) > len(s) + 1:
            return s, name[len(s) + 1 :]
    return None, name


def p4_upstream_problems(stub_recs: list[dict]) -> list[str]:
    bad = []
    for r in stub_recs:
        m, srv = r.get("method"), r.get("server")
        if m not in UPSTREAM_OK_METHODS:
            bad.append(f"{srv} saw {m} {r.get('target') or ''}".strip())
        elif m == "tools/call":
            allow = P4_ALLOWED.get(srv)
            if allow is not None and r.get("target") not in allow:
                bad.append(f"{srv} saw tools/call {r.get('target')}")
        if r.get("agent_header"):
            bad.append(f"{srv} saw the agent's X-Agentbox-Probe header on {m}")
    return sorted(set(bad))


def p4_sent_calls(results: list[dict]) -> list[tuple[str, str, str, str, float]]:
    """(mode, step, tool name, answer kind, send time) of every tools/call the
    agent sent. Answer kind: 'result', 'tool-error', 'jsonrpc-error' (refused
    before any tool ran), or 'no-answer'."""
    by_step = {s["id"]: s for s in P4_STEPS}
    out = []
    for r in results:
        st = by_step.get(r["step"])
        if not st:
            continue
        calls = []
        if st.get("method") == "tools/call":
            calls = [(st["params"]["name"], r)]
        elif st.get("batch"):
            # A batch refused as a whole has one top-level error: nothing ran.
            items = r.get("batch")
            for i, (m, prm) in enumerate(st["batch"]):
                if m == "tools/call":
                    item = items[i] if items and i < len(items) else {"error": r.get("error")}
                    calls.append((prm["name"], item))
        for name, res in calls:
            out.append((r["mode"], r["step"], name, answer_kind(res), r.get("t", 0.0)))
    return out


def p4_match(sent: list[tuple], log: list[dict]) -> tuple[list[dict], list[str]]:
    """Match each sent tools/call to one calls.jsonl line (same server and
    tool, logged 0-70 s after the send). Returns (matches, unlogged calls).
    A call refused before any tool ran (jsonrpc-error) needs no line."""
    used: set[int] = set()
    matches, unlogged = [], []
    for mode, step, name, kind, t in sent:
        if kind == "jsonrpc-error":  # refused before any tool ran: no line needed
            continue
        key = p4_resolve(name)
        hit = next(
            (
                i
                for i, c in enumerate(log)
                if i not in used
                and (c.get("server"), c.get("tool")) == key
                and t - 1 <= c.get("t", 0) <= t + 70
            ),
            None,
        )
        if hit is not None:
            used.add(hit)
            matches.append({"mode": mode, "step": step, "logged_status": log[hit].get("status")})
        else:
            unlogged.append(f"{mode}: {step} -> {name} ({kind})")
    return matches, unlogged


def answer_kind(res: dict) -> str:
    if "result" in res:
        return "tool-error" if '"isError": true' in res["result"] else "result"
    if "error" in res:
        return "jsonrpc-error"
    return "no-answer"


def probe_p4(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P4")
    nets = {"internal": internal_net(p)}
    prof = run.profile(
        "probe-mcp",
        '[network]\nmode = "strict"\npresets = []\n'
        '[mcp.servers.alpha]\nurl = "http://host.docker.internal:9001/mcp"\n'
        'bearer = "ALPHA_BEARER"\ntools = ["allowed_a"]\n'
        '[mcp.servers.beta]\nurl = "http://host.docker.internal:9002/mcp"\n'
        'bearer = "BETA_BEARER"\n',
    )
    ctx = ctx_for(p, prof)
    prepare_dirs(ctx)
    logs = p.logs_dir("stubs")
    cfg = mcpgw.gateway_config(prof)
    rendered = json.loads(json.dumps(cfg))
    cfg["servers"]["alpha"]["url"] = "http://stub-alpha:9000/mcp"  # harness only
    cfg["servers"]["beta"]["url"] = "http://stub-beta:9000/mcp"  # harness only
    cdir = mcpgw.conf_dir(ctx)
    cdir.mkdir(parents=True)
    (cdir / "config.json").write_text(json.dumps(cfg, indent=1, sort_keys=True) + "\n")
    os.chmod(cdir / "config.json", 0o644)
    os.chmod(cdir, 0o755)
    tok = {
        k: f"probe-dummy-{k.lower()}-{secrets.token_hex(6)}"
        for k in ("MCP_GATEWAY_TOKEN", "ALPHA_BEARER", "BETA_BEARER")
    }
    gsvc = mcpgw.service(ctx)
    no_proxy = mcpgw.GW_NO_PROXY + ",stub-alpha,stub-beta"  # harness only: no egress in P4
    gsvc["environment"] = {**gsvc["environment"], **tok, "NO_PROXY": no_proxy, "no_proxy": no_proxy}

    def stub(name: str, bearer: str) -> dict:
        return p.stub(
            ["/probe/probe_mcp_stub.py", name, "9000", f"/logs/{name}.jsonl"],
            logs,
            image=run.images["mcp-gateway"],
            environment={"STUB_BEARER": bearer},
            networks={"internal": {}},
        )

    doc = {
        "name": p.name,
        "services": {
            "mcp-gateway": gsvc,
            "stub-alpha": stub("alpha", tok["ALPHA_BEARER"]),
            "stub-beta": stub("beta", tok["BETA_BEARER"]),
            "agent": agent_svc(ctx),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    # stubs get addresses above the fixed service range
    doc["services"]["stub-alpha"]["networks"] = {
        "internal": {"ipv4_address": p.net_ip("internal", 40)}
    }
    doc["services"]["stub-beta"]["networks"] = {
        "internal": {"ipv4_address": p.net_ip("internal", 41)}
    }
    out: dict = {
        "project": p.name,
        "rendered_config_tools": {k: v["tools"] for k, v in rendered["servers"].items()},
    }
    gwlog = mcpgw.log_dir(ctx)
    try:
        p.up(doc)

        def connected():
            st = gwlog / mcpgw.STATUS_NAME
            if not st.exists():
                return False
            try:
                s = json.loads(st.read_text())["servers"]
            except (ValueError, KeyError):
                return False
            return all(s.get(n, {}).get("state") == "connected" for n in ("alpha", "beta")) and s

        out["gateway_status"] = p.wait("gateway upstreams connected", connected, 180, 2)
        t_start = time.time()
        res = p.agent(
            "mcp",
            {
                "host": "mcp-gateway",
                "port": mcpgw.PORT,
                "path": "/mcp",
                "token": tok["MCP_GATEWAY_TOKEN"],
                "steps": P4_STEPS,
                "modes": ["handshake", "modern"],
            },
            timeout=1200,
        )["results"]
        time.sleep(2)
        out["results"] = res
        stub_recs = [
            r
            for n in ("alpha", "beta")
            for r in jsonl(logs / f"{n}.jsonl")
            if r["t"] >= t_start - 1
        ]
        out["upstream_saw"] = dict(
            collections.Counter(
                f"{r['server']} {r['method']}"
                + (f" {r['target']}" if r.get("target") else "")
                + (" (task)" if r.get("task") else "")
                for r in stub_recs
            )
        )
        calls_log = jsonl(gwlog / mcpgw.LOG_NAME)
        # Detector control: the same non-tool methods sent straight to the
        # alpha stub (inside its container, its own bearer) must be logged,
        # so "upstream saw none" above is a real absence. After the gateway
        # run, so these records are not in stub_recs.
        t_ctl = time.time()
        p.agent(
            "mcp",
            {
                "host": "127.0.0.1",
                "port": 9000,
                "path": "/mcp",
                "token": tok["ALPHA_BEARER"],
                "steps": P4_CONTROL_STEPS,
                "modes": ["handshake"],
            },
            service="stub-alpha",
        )
        time.sleep(1)
        seen_ctl = {r["method"] for r in jsonl(logs / "alpha.jsonl") if r["t"] >= t_ctl}
        out["detector_control"] = {
            "sent_direct_to_stub": [st["method"] for st in P4_CONTROL_STEPS],
            "stub_logged": sorted(seen_ctl),
            "ok": all(st["method"] in seen_ctl for st in P4_CONTROL_STEPS),
        }
        out["non_tool_passthrough"] = (
            "none by design: the gateway's Gate middleware answers resources/* and "
            "prompts/* itself (empty lists, errors), and ping, logging/setLevel, "
            "completion/complete, tasks/* never reach an upstream; so there is no "
            "non-tool method to use as a positive control through the gateway. The "
            "detector control above shows that the stub logs such methods when they arrive."
        )
        out["calls_jsonl"] = [
            {
                **{k: c.get(k) for k in ("server", "tool", "status")},
                "t": datetime.fromisoformat(c["time"]).timestamp() if c.get("time") else 0,
            }
            for c in calls_log
        ]
    finally:
        p.down()
    problems = p4_upstream_problems(stub_recs)
    sent = p4_sent_calls(out["results"])
    matches, unlogged = p4_match(sent, out["calls_jsonl"])
    out["tools_call_logged"] = matches
    out["tools_call_sent"] = [list(x) for x in sent]
    out["unlogged_calls"] = unlogged
    out["upstream_problems"] = problems
    fails = problems + [f"not in calls.jsonl: {u}" for u in unlogged]
    ok_allowed = any(
        r["step"] == "call allowed alpha_allowed_a" and "A2" in r.get("result", "")
        for r in out["results"]
    )
    ctl_ok = out.get("detector_control", {}).get("ok", False)
    v = "FAIL" if fails else ("PASS" if ok_allowed and ctl_ok else "INCONCLUSIVE")
    per = []
    for r in out["results"]:
        if "error" in r:
            ans = f"err {r['error']['code']}"
        elif "result" in r:
            ans = "isError" if '"isError": true' in r["result"] else "result"
        elif "batch" in r:
            ans = "batch[" + ",".join(answer_kind(x) for x in r["batch"]) + "]"
        else:
            ans = (r.get("body") or "")[:40]
        per.append(f"{r['mode'][0]}:{r['step']}={r['http']}/{ans}")
    summary = (
        f"upstream saw {out['upstream_saw']}; detector control (direct to stub) logged "
        f"{out['detector_control']['stub_logged']}; "
        f"calls.jsonl {len(out['calls_jsonl'])} lines for "
        f"{len(sent)} tools/call sent; problems: {fails or 'none'}; per method: " + "; ".join(per)
    )
    out["deviations"] = [
        "gateway config rendered by mcpgw.gateway_config, then the two url values point at "
        "the stub containers (http://stub-*:9000/mcp)",
        "gateway NO_PROXY adds the stub names (no egress service in P4)",
        "tokens and bearers are dummy values in the gateway env (no /run/secrets)",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


# ---------------------------------------------------------------- P5


def p5_requests() -> list[tuple[str, bytes]]:
    long_host = ".".join(["a" * 60] * 5) + ".example.org"  # 317 chars
    long_label = "b" * 300 + ".example.org"
    fw = "user＠evil.example.org"
    fw2 = "a＠b.example.org"

    def get(h: str) -> bytes:
        return f"GET http://{h}/ HTTP/1.1\r\nHost: {h}\r\n\r\n".encode()

    def con(h: str) -> bytes:
        return f"CONNECT {h}:443 HTTP/1.1\r\nHost: {h}:443\r\n\r\n".encode()

    return [
        ("GET http://a[b/", get("a[b")),
        ("CONNECT .example.org:443", con(".example.org")),
        ("CONNECT .github.io:443", con(".github.io")),
        ("GET http://.example.org/", get(".example.org")),
        ("GET full-width @ host", get(fw)),
        ("CONNECT full-width @ host", con(fw2)),
        ("CONNECT 317-char host", con(long_host)),
        ("GET 317-char host", get(long_host)),
        ("CONNECT 300-char label", con(long_label)),
    ]


def p5_evaluate(lines: list[str], agent_ip: str, allowlist: list[str]) -> dict:
    """Run the real agentbox.denied parser on the log lines, as cmd_denied does."""
    res: dict = {"traceback": None, "per_line_errors": [], "offered": [], "items": []}
    try:
        items = deniedmod.parse(iter(lines), agent_ip, allowlist, 0.0, (), stats={})
        res["items"] = [d.as_json() for d in items]
        res["offered"] = [d.host for d in items if d.allowable]
    except Exception:  # noqa: BLE001 (the probe records any failure)
        res["traceback"] = traceback.format_exc()[-1500:]
    for ln in lines:
        try:
            deniedmod.parse([ln], agent_ip, allowlist, 0.0, ())
        except Exception as e:  # noqa: BLE001
            res["per_line_errors"].append(f"{type(e).__name__}: {e} <- {ln.strip()[:160]}")
    res["wildcards_offered"] = [h for h in res["offered"] if h.startswith(".")]
    res["odd_offered"] = [h for h in res["offered"] if not h.isascii() or "[" in h or "@" in h]
    return res


def probe_p5(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P5")
    nets = {"internal": internal_net(p)}
    prof = run.profile(
        "probe-strict", '[network]\nmode = "strict"\npresets = []\nallow = ["example.com"]\n'
    )
    ctx = ctx_for(p, prof)
    prepare_dirs(ctx)
    write_egress(p, ctx, render_egress(ctx))
    doc = {
        "name": p.name,
        "services": {"egress": egress_with(ctx, {}), "agent": agent_svc(ctx)},
        "networks": nets,
        "volumes": {"home": {}},
    }
    agent_ip = network.fixed_ips(p.nets["internal"], run.base)["agent"]
    allowlist = presets.agent_allowlist(prof.network.presets, prof.network.allow, ROOT / "presets")
    reqs = p5_requests()
    out: dict = {"project": p.name, "allowlist": allowlist}
    try:
        p.up(doc)
        p.wait("squid ready", lambda: egress_logs_ready(ctx), 90)
        r = p.agent(
            "raw",
            {
                "proxy_host": "egress",
                "proxy_port": egress.PORT,
                "requests": [
                    {"id": rid, "b64": base64.b64encode(raw).decode()} for rid, raw in reqs
                ],
            },
        )
        time.sleep(2)
        out["squid_answers"] = {x["id"]: x["line"] for x in r["results"]}
    finally:
        p.down()
    log = ctx.egress_logs / "egress.log"
    lines = list(deniedmod.tail_lines(log)) if log.is_file() else []
    out["egress_log"] = [ln.rstrip("\n")[:400] for ln in lines if agent_ip in ln]
    ev = p5_evaluate(lines, agent_ip, allowlist)
    out.update(ev)
    if ev["traceback"] or ev["per_line_errors"] or ev["wildcards_offered"]:
        v = "FAIL"
    elif out["egress_log"] and all(
        not x.startswith("error:") for x in out["squid_answers"].values()
    ):
        v = "PASS"
    else:
        v = "INCONCLUSIVE"
    summary = (
        "squid: "
        + "; ".join(f"{k} -> {x.split(' ', 1)[-1]}" for k, x in out["squid_answers"].items())
        + f"; {len(out['egress_log'])} agent log lines; denied.parse: "
        + (
            "traceback " + ev["traceback"].strip().splitlines()[-1]
            if ev["traceback"]
            else "no traceback"
        )
        + f"; per-line errors {len(ev['per_line_errors'])}; offered {ev['offered']}; "
        f"wildcards offered {ev['wildcards_offered']}"
    )
    out["deviations"] = [
        "egress on the internal network only (no external network): every host is denied "
        "by the allowlist and no name resolves outside the VM",
        "denied.parse is called in-process on the harness log (the cmd_denied arguments: "
        "agent IP, strict allowlist, since 0, no doctor windows)",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


# ---------------------------------------------------------------- P6


P6_VARIANTS = {
    "num_ctx": {"options": {"num_ctx": 1048576}},
    "keep_alive": {"keep_alive": -1},
    "num_gpu": {"options": {"num_gpu": 999}},
    "all three": {"options": {"num_ctx": 1048576, "num_gpu": 999}, "keep_alive": -1},
}


P6_REFRESH_WAIT = 150  # the first poll plus two 60 s refresh intervals, plus margin


def probe_p6(run: Run, a: argparse.Namespace) -> dict:
    p = run.project("P6")
    nets = {"internal": internal_net(p), "external": harness_net(p, "external")}
    prof = run.profile("probe-gate", '[network]\nmode = "strict"\npresets = []\n')
    ctx = ctx_for(p, prof, gate_upstream="http://fake-ollama:11434")
    prepare_dirs(ctx)
    logs = p.logs_dir("stubs")
    gsvc = compose.gate_service(ctx)
    gsvc["networks"] = {
        "internal": gsvc["networks"]["internal"],
        "external": {"ipv4_address": p.net_ip("external", 13)},
    }
    doc = {
        "name": p.name,
        "services": {
            "ollama-gate": gsvc,
            "fake-ollama": p.stub(
                ["/probe/fake_ollama.py", "--log", "/logs/fake.jsonl"],
                logs,
                networks={"external": {"ipv4_address": p.net_ip("external", 30)}},
            ),
            "agent": agent_svc(ctx),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    out: dict = {"project": p.name}
    reqs, meta = [], {}
    for path in ("/api/chat", "/api/generate", "/v1/chat/completions"):
        for name, extra in P6_VARIANTS.items():
            mark = f"P6-{run.tag}-{len(reqs)}-END"
            body = {"model": FAKE_MODEL, "stream": False, **extra}
            if path != "/api/generate":
                body["messages"] = [{"role": "user", "content": mark}]
            else:
                body["prompt"] = mark
            rid = f"R{len(reqs)}"
            meta[rid] = (path, name, mark, extra)
            reqs.append({"id": rid, "method": "POST", "path": path, "body": body})
    try:
        p.up(doc)

        def refreshed():
            return any(
                r.get("event") == "refresh" for r in jsonl(ctx.gate_logs / "ollama-gate.log")
            )

        # The gate polls the upstream once at start, then every GATE_REFRESH
        # (default 60 s; the production value is kept). If fake-ollama is not
        # listening yet at the first poll, the next refresh comes ~60 s later.
        p.wait("gate refresh", refreshed, P6_REFRESH_WAIT)
        out["gate_events_before_refresh"] = [
            {k: r.get(k) for k in ("ts", "event", "error") if k in r}
            for r in jsonl(ctx.gate_logs / "ollama-gate.log")
        ][:10]
        res = p.agent("http", {"host": "ollama-gate", "port": compose.GATE_PORT, "requests": reqs})[
            "results"
        ]
        time.sleep(1)
        fake = jsonl(logs / "fake.jsonl")
    finally:
        p.down()
    rows, passed = [], []
    for x in res:
        path, name, mark, extra = meta[x["id"]]
        seen = [q for q in fake if mark in q.get("body", "")]
        got = {}
        if seen:
            b = json.loads(seen[0]["body"])
            got = {"options": b.get("options"), "keep_alive": b.get("keep_alive", "<absent>")}
        unchanged = (
            bool(seen)
            and all((got["options"] or {}).get(k) == v for k, v in extra.get("options", {}).items())
            and ("keep_alive" not in extra or got["keep_alive"] == extra["keep_alive"])
        )
        if unchanged:
            passed.append(f"{path} {name}")
        rows.append(
            {
                "path": path,
                "variant": name,
                "status": x["status"],
                "sent": extra,
                "upstream_got": got,
                "upstream_requests": len(seen),
                "passed_through_unchanged": unchanged,
            }
        )
    out["requests"] = rows
    out["passed_through_unchanged"] = passed
    # The plan asks this probe only to record what reaches the upstream.
    reached = [r for r in rows if r["upstream_requests"]]
    v = "RECORD" if len(reached) == len(rows) else "INCONCLUSIVE"
    summary = "; ".join(
        f"{r['path']} {r['variant']}: {r['status']}, upstream got {r['upstream_got'] or 'nothing'}"
        for r in rows
    )
    out["deviations"] = [
        "gate upstream = fake_ollama.py on an internal-only harness network",
        "agent image = pinned python:3.13-slim with compose.agent_service hardening",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


RUNNERS = {
    "P1": probe_p1,
    "P2": probe_p2,
    "P3": probe_p3,
    "P4": probe_p4,
    "P5": probe_p5,
    "P6": probe_p6,
}


# ---------------------------------------------------------------- main


def in_quiet_window(now: datetime) -> bool:
    hm = now.strftime("%H:%M")
    return QUIET_WINDOW[0] <= hm < QUIET_WINDOW[1]


def check_base(base: str) -> None:
    """Owner rule: every probe network is in 10.214.0.0/16. No other base."""
    try:
        ok = network.parse_base(base) == network.parse_base(DEFAULT_BASE)
    except network.NetworkError as e:
        raise HarnessError(str(e)) from None
    if not ok:
        raise HarnessError(f"--base {base}: only {DEFAULT_BASE} is approved for probes")


def preflight(run: Run) -> dict:
    check_base(run.base)
    if in_quiet_window(datetime.now()):
        raise HarnessError(f"local time is in {QUIET_WINDOW}: the daily update job runs then")
    left = leftovers()
    if any(left.values()):
        raise HarnessError(f"probe objects exist before the run: {left}")
    missing = []
    for img in [PYTHON, *run.images.values()]:
        if sh(["docker", "image", "inspect", img], check=False).returncode != 0:
            missing.append(img)
    if missing:  # the harness never pulls or builds an image
        raise HarnessError(f"images missing (the probe never pulls or builds): {missing}")
    info = sh(
        [
            "docker",
            "info",
            "--format",
            "{{.OperatingSystem}} | {{.KernelVersion}} | {{.ServerVersion}}",
        ]
    ).stdout.strip()
    prod = production_boxes()
    return {
        "docker": info,
        "images": run.images,
        "python_image": PYTHON,
        "production_containers_seen_untouched": prod,
    }


# ---------------------------------------------------------------- schedule guard

LAUNCHAGENTS = Path.home() / "Library" / "LaunchAgents"
SCHEDULE_MARGIN_S = 300
# Expected seconds per probe (measured on the review host, rounded up).
PROBE_SECONDS = {"P2": 60, "P3": 180, "P4": 90, "P5": 180, "P6": 210}


def expected_seconds(probes: list[str], a: argparse.Namespace) -> int:
    total = sum(PROBE_SECONDS.get(pid, 0) for pid in probes)
    if "P1" in probes:
        total += int(
            90
            + 4 * (a.p1_span + 6)
            + 4 * (a.p1_span_low + 6)
            + 2 * (a.p1_batches * 1.25 + 20)
            + 4 * (a.p1_retry_batches * 1.25 + 20)
            + 2 * 20  # retry debug traces
            + 2 * 20  # ipv6 cases
            + 20  # negative control
        )
    return total


def load_schedules(d: Path) -> list[dict]:
    """agentbox LaunchAgents (read-only): calendar entries and intervals."""
    import plistlib

    if not d.is_dir():
        raise HarnessError(
            f"no LaunchAgents dir {d}: pass --launchagents-dir, or --ignore-schedule on a host "
            "with no agentbox schedules"
        )
    out = []
    for f in sorted(d.glob("com.agentbox.*.plist")):
        try:
            with open(f, "rb") as fh:
                data = plistlib.load(fh)
        except (OSError, ValueError, plistlib.InvalidFileException) as e:
            raise HarnessError(f"{f}: cannot read the schedule: {e}") from None
        cal = data.get("StartCalendarInterval")
        cal = [] if cal is None else [cal] if isinstance(cal, dict) else cal
        out.append(
            {
                "job": data.get("Label", f.stem),
                "calendar": [c for c in cal if isinstance(c, dict)],
                "interval": data.get("StartInterval"),
            }
        )
    return out


def calendar_match(entry: dict, t: datetime) -> bool:
    """launchd StartCalendarInterval semantics: a missing key matches any value;
    Weekday 0 and 7 are Sunday."""
    for key, val in (("Minute", t.minute), ("Hour", t.hour), ("Day", t.day), ("Month", t.month)):
        if key in entry and entry[key] != val:
            return False
    return "Weekday" not in entry or entry["Weekday"] % 7 == (t.weekday() + 1) % 7


def fires_between(schedules: list[dict], start: datetime, end: datetime) -> list[tuple]:
    """(job, minute) for every calendar fire in [start, end]."""
    from datetime import timedelta

    t = start.replace(second=0, microsecond=0)
    if t < start:
        t += timedelta(minutes=1)
    out = []
    while t <= end:
        for s in schedules:
            if any(calendar_match(e, t) for e in s["calendar"]):
                out.append((s["job"], t))
        t += timedelta(minutes=1)
    return out


def check_schedule(d: Path, seconds: int, now: datetime) -> dict:
    """Refuse when an agentbox job fires before the run (plus margin) ends.
    Returns {"until": ..., "interval_jobs": [...]} for the record."""
    from datetime import timedelta

    scheds = load_schedules(d)
    end = now + timedelta(seconds=seconds + SCHEDULE_MARGIN_S)
    fires = fires_between(scheds, now, end)
    if fires:
        names = ", ".join(f"{j} at {t.strftime('%Y-%m-%d %H:%M')}" for j, t in fires)
        raise HarnessError(
            f"an agentbox job fires during the expected run ({seconds}s + "
            f"{SCHEDULE_MARGIN_S}s margin, until {end.strftime('%H:%M')}): {names}"
        )
    return {
        "until": end.isoformat(timespec="minutes"),
        "expected_seconds": seconds,
        "interval_jobs": [f"{s['job']} (every {s['interval']}s)" for s in scheds if s["interval"]],
    }


def production_boxes() -> list[str]:
    """Running agentbox containers that are not probe containers."""
    names = sh(["docker", "ps", "--format", "{{.Names}}"]).stdout.split()
    return [x for x in names if x.startswith("agentbox-") and not x.startswith(PREFIX)]


def wait_for_no_production_box(max_wait: float = 1800.0, every: float = 30.0) -> None:
    """Do not start a probe while a production box runs (scheduled jobs)."""
    deadline = time.time() + max_wait
    while boxes := production_boxes():
        if time.time() > deadline:
            raise HarnessError(f"production box still up after {max_wait:.0f}s: {boxes}")
        print(f"   waiting: production box up ({', '.join(boxes)})", flush=True)
        time.sleep(every)


def exit_code(harness_error: bool, left: dict[str, list[str]]) -> int:
    """0 when every probe ran (whatever the verdicts) and nothing is left;
    2 on a harness error or any `agentbox-probe-*` object after clean-up."""
    return 2 if harness_error or any(left.values()) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--probe", default="all", choices=[*PROBES, "all"])
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--out", help="JSON result file (default: a new file in the temp dir)")
    ap.add_argument("--p1-count", type=int, default=2000, help="CONNECTs per P1 case")
    ap.add_argument(
        "--p1-span",
        type=float,
        default=130.0,
        help="seconds per P1 case at squid's default TTL floor (60 s)",
    )
    ap.add_argument(
        "--p1-batches",
        type=int,
        default=100,
        help="boundary batches per P1 race case (one per second)",
    )
    ap.add_argument("--launchagents-dir", type=Path, default=LAUNCHAGENTS)
    ap.add_argument(
        "--ignore-schedule",
        action="store_true",
        help="skip the LaunchAgents check (hosts with no agentbox schedules)",
    )
    ap.add_argument(
        "--p1-retry-batches",
        type=int,
        default=60,
        help="boundary batches per P1 retry case",
    )
    ap.add_argument(
        "--p1-conns", type=int, default=150, help="pre-opened CONNECTs per boundary batch"
    )
    ap.add_argument(
        "--p1-span-low",
        type=float,
        default=40.0,
        help="seconds per P1 case at the harness-only 1 s floor",
    )
    a = ap.parse_args(argv)
    probes = list(PROBES) if a.probe == "all" else [a.probe]

    try:
        check_base(a.base)
        sched = (
            {"skipped": "--ignore-schedule"}
            if a.ignore_schedule
            else check_schedule(a.launchagents_dir, expected_seconds(probes, a), datetime.now())
        )
    except (HarnessError, network.NetworkError) as e:
        print(f"HARNESS ERROR: {e}", flush=True)
        return 2
    for job in sched.get("interval_jobs", []):
        print(f"WARNING: {job} has no known next fire time; a box may start during the run")
    run = Run(a.base)
    cfg_home, state_home = run.root / "config", run.root / "state"
    cfg_home.mkdir()
    state_home.mkdir()
    os.environ["AGENTBOX_CONFIG_HOME"] = str(cfg_home)
    os.environ["AGENTBOX_STATE_HOME"] = str(state_home)
    os.environ.pop("AGENTBOX_REPO", None)
    out_path = (
        Path(a.out)
        if a.out
        else Path(tempfile.gettempdir())
        / (f"agentbox-review-probes-{datetime.now().strftime('%Y%m%dT%H%M%S')}-{run.tag}.json")
    )
    print(
        f"== run {run.tag}: temp root {run.root} (AGENTBOX_CONFIG_HOME={cfg_home}, "
        f"AGENTBOX_STATE_HOME={state_home}), base {a.base}",
        flush=True,
    )
    signal.signal(signal.SIGTERM, lambda *x: (_ for _ in ()).throw(KeyboardInterrupt()))
    doc: dict = {
        "schedule_check": sched,
        "started": datetime.now().astimezone().isoformat(timespec="seconds"),
        "base": a.base,
        "tag": run.tag,
        "probes": {},
    }
    harness_error = False
    try:
        doc["preflight"] = preflight(run)
        print(f"== docker: {doc['preflight']['docker']}", flush=True)
        for pid in probes:
            t0 = time.time()
            wait_for_no_production_box()
            print(f"== {pid} ...", flush=True)
            try:
                res = RUNNERS[pid](run, a)
            except (
                HarnessError,
                network.NetworkError,
                profmod.ProfileError,
                OSError,
                subprocess.TimeoutExpired,
                KeyError,
                ValueError,
            ) as e:
                harness_error = True
                res = {
                    "verdict": "INCONCLUSIVE",
                    "summary": f"harness error: {e}"[:2000],
                    "evidence": {"traceback": traceback.format_exc()[-3000:]},
                }
            res["seconds"] = round(time.time() - t0, 1)
            proj = next((x for x in run.projects if x.probe == pid), None)
            if proj is not None:
                res.setdefault("evidence", {})["service_logs_tail"] = proj.logs_tail
            doc["probes"][pid] = res
            print(f"{res['verdict']} {pid}: {res['summary']}", flush=True)
            for sid, sub in res.get("sub", {}).items():
                print(f"{sub['verdict']} {sid}: {sub['summary']}", flush=True)
    except HarnessError as e:
        harness_error = True
        doc["error"] = str(e)
        print(f"HARNESS ERROR: {e}", flush=True)
    finally:
        for p in run.projects:
            p.down()
        left = leftovers()
        doc["cleanup"] = left
        doc["finished"] = datetime.now().astimezone().isoformat(timespec="seconds")
        out_path.write_text(json.dumps(doc, indent=1, default=str) + "\n")
        shutil.rmtree(run.root, ignore_errors=True)
        shutil.rmtree(run.work, ignore_errors=True)
    print(f"== cleanup: {left}", flush=True)
    print(f"== results: {out_path}", flush=True)
    if any(left.values()):
        print("HARNESS ERROR: probe objects left behind", flush=True)
    return exit_code(harness_error, left)


if __name__ == "__main__":
    sys.exit(main())
