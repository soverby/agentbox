#!/usr/bin/env python3
"""Security review probes P1 to P6 (the review's safe probe plan).

Each probe renders a scratch Compose project from the real agentbox modules
(egress.py, compose.py, network.py, router.py, mcpgw.py), runs it against
stubs only, prints one line `PASS|FAIL|INCONCLUSIVE <id>: <evidence>`, and
always removes the project. FAIL = the gap of the finding is real.
INCONCLUSIVE = the probe could not exercise the condition it tests.

  P1 (F2)  DNS rebinding against squid's private_dst rule (open mode)
  P2 (F5)  host listener reachable at the internal bridge gateway
  P3 (F7)  LiteLLM router: unlisted routes, request fields that reroute
  P4 (F7)  MCP gateway: every MCP method, batch, tasks, call log
  P5 (F9)  crafted host names through squid, then `agentbox.denied` parsing
  P6 (F10) ollama-gate pass-through of num_ctx / keep_alive / num_gpu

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
    return {
        "t": ts,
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


def p1_case_eval(kinds_needed, dns, acc, canary, window, egress_ip, canary_ip) -> dict:
    """Verdict of one P1 case from the DNS log, squid log and canary log."""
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
    write_egress(p, ctx, render_egress(ctx, harness_line))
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
                [
                    "/probe/probe_stubs.py",
                    "dns",
                    "--zone",
                    P1_ZONE,
                    "--public",
                    PUBLIC_IP,
                    "--private",
                    canary_ip,
                    "--log",
                    "/logs/dns.jsonl",
                ],
                logs,
                networks={"external": {"ipv4_address": dns_ip}},
            ),
            "canary": p.stub(
                [
                    "/probe/probe_stubs.py",
                    "listen",
                    "--port",
                    "443",
                    "--name",
                    "canary",
                    "--log",
                    "/logs/canary.jsonl",
                ],
                logs,
                networks={"external": {"ipv4_address": canary_ip}},
            ),
            "public": p.stub(
                [
                    "/probe/probe_stubs.py",
                    "listen",
                    "--port",
                    "443",
                    "--name",
                    "public",
                    "--log",
                    "/logs/public.jsonl",
                ],
                logs,
                networks={"testnet": {"ipv4_address": PUBLIC_IP}},
            ),
        },
        "networks": nets,
        "volumes": {"home": {}},
    }
    out: dict = {"project": p.name, "cases": {}}
    try:
        p.up(doc)
        p.wait("squid ready", lambda: egress_logs_ready(ctx), 90)
        p.wait(
            "stubs ready",
            lambda: sum(
                1
                for x in ("dns", "canary", "public")
                for r in jsonl(logs / f"{x}.jsonl")
                if r.get("event") == "ready"
            )
            >= 3,
            30,
        )
        # positive control: the canary counts a connection (from the dns stub)
        ctl = p.agent("tcp", {"targets": [f"{canary_ip}:443"]}, service="dns")
        time.sleep(1)
        ctl_hits = [c for c in jsonl(logs / "canary.jsonl") if c.get("peer") == dns_ip]
        out["canary_control"] = {"connect": ctl["results"][0]["result"], "logged": len(ctl_hits)}
        floors = [
            ("f60", "squid default floor: negative_dns_ttl 1 minute", None, a.p1_span),
            ("f1", "harness-only floor: negative_dns_ttl 1 seconds", 1, a.p1_span_low),
        ]
        for sub, label, floor, span in floors:
            if floor is not None:
                extra = harness_line + f"# harness only (P1 {sub}): lower TTL floor\n"
                extra += f"negative_dns_ttl {floor} seconds\n"
                write_egress(p, ctx, render_egress(ctx, extra))
                p.exec("egress", egress.RELOAD_ARGV, check=True)
                time.sleep(3)
            for cid, desc, kinds, needed in P1_CASES:
                names = [f"{k}-{sub}-{run.tag}.{P1_ZONE}" for k in kinds]
                print(f"   P1 {sub} case {cid}: {a.p1_count} CONNECTs over {span}s", flush=True)
                burst = p.agent(
                    "burst",
                    {
                        "proxy_host": "egress",
                        "proxy_port": egress.PORT,
                        "names": names,
                        "count": a.p1_count,
                        "span": span,
                    },
                    timeout=span + 600,
                )
                time.sleep(2)
                window = (burst["t_start"], burst["t_end"])
                dns = [
                    q
                    for q in jsonl(logs / "dns.jsonl")
                    if q.get("qname")
                    in names + [f"target-{n.split('.')[0]}.{P1_ZONE}" for n in names]
                ]
                acc = [
                    x
                    for x in access_log(ctx.egress_logs / "egress.log")
                    if x["url"].split(":")[0] in names
                ]
                canary = jsonl(logs / "canary.jsonl")
                canary = [c for c in canary if window[0] - 1 <= c["t"] <= window[1] + 10]
                ev = p1_case_eval(needed, dns, acc, canary, window, ext_egress, canary_ip)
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
        out["canary_total_from_egress"] = len(
            [c for c in jsonl(logs / "canary.jsonl") if c.get("peer") == ext_egress]
        )
        out["public_total_from_egress"] = len(
            [c for c in jsonl(logs / "public.jsonl") if c.get("peer") == EGRESS_TESTNET_IP]
        )
    finally:
        p.down()
    verdicts = [c["verdict"] for c in out["cases"].values()]
    control_ok = out.get("canary_control", {}).get("logged", 0) >= 1
    if "FAIL" in verdicts or out.get("canary_total_from_egress", 0) > 0:
        v = "FAIL"
    elif verdicts and all(x == "PASS" for x in verdicts) and control_ok:
        v = "PASS"
    else:
        v = "INCONCLUSIVE"
    parts = [
        f"{k}: canary {c['canary_connections']}, dns {c['dns_answers_in_window']}, "
        f"squid {c['squid_codes']}"
        for k, c in out["cases"].items()
    ]
    summary = (
        f"canary connections from squid = {out.get('canary_total_from_egress')} "
        f"(control logged {out.get('canary_control', {}).get('logged')}); "
        f"public tunnels {out.get('public_total_from_egress')}; " + "; ".join(parts)
    )
    out["deviations"] = [
        f"squid.conf + 'dns_nameservers {dns_ip}' (stub DNS as only resolver)",
        "sub-case f1 adds 'negative_dns_ttl 1 seconds' (lower TTL floor)",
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
        time.sleep(1)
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
    out["deviations"] = [
        "agent image = pinned python:3.13-slim with compose.agent_service hardening",
        "no egress/gate/gateway services (not needed for a TCP connect)",
    ]
    return {"verdict": v, "summary": summary, "evidence": out}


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
        oa = p.agent("http", {"host": "router", "port": router.PORT, "requests": [
            {"id": "openapi", "method": "GET", "path": "/openapi.json", "headers": auth,
             "full": True}]})["results"][0]  # fmt: skip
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
            {"host": "router", "port": router.PORT, "requests": reqs, "threads": 8, "timeout": 30},
            timeout=1800,
        )["results"]
        by_id = {x["id"]: x for x in sweep}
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
                        {"route": f"{m} {path}", "status": st, "text": by_id[key]["text"][:160]}
                    )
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
        # Denials are logged at once: name the sweep requests in flight then.
        cands = sorted(
            f"{sweep_reqs[y['id']]['method']} {sweep_reqs[y['id']]['path']}"
            for y in sweep
            if y["t0"] - 0.5 <= x["t"] <= y["t1"] + 0.5
        )
        sw0, sw1 = out["sweep_window"]
        phase = "route sweep" if sw0 - 1 <= x["t"] <= sw1 + 1 else "field tests"
        fail_reasons.append(
            f"router tried {x['url']} ({x['code']}/{x['status']}) during the {phase}; "
            f"requests in flight: {cands[:10]}"
        )
    if answered:
        fail_reasons += [f"unlisted route answers: {x['route']} -> {x['status']}" for x in answered]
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
    v = "FAIL" if fails else ("PASS" if ok_allowed else "INCONCLUSIVE")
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
        f"upstream saw {out['upstream_saw']}; calls.jsonl {len(out['calls_jsonl'])} lines for "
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
    for path in ("/api/chat", "/api/generate"):
        for name, extra in P6_VARIANTS.items():
            mark = f"P6-{run.tag}-{len(reqs)}-END"
            body = {"model": FAKE_MODEL, "stream": False, **extra}
            if path == "/api/chat":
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

        p.wait("gate refresh", refreshed, 60)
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
    reached = [r for r in rows if r["upstream_requests"]]
    if passed:
        v = "FAIL"
    elif len(reached) == len(rows):
        v = "PASS"
    else:
        v = "INCONCLUSIVE"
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
    """Refuse the production default base (and anything that overlaps it)."""
    b = network.parse_base(base)
    if b.overlaps(network.parse_base(network.DEFAULT_BASE)):
        raise HarnessError(f"--base {base} overlaps the production default; use {DEFAULT_BASE}")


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
    if PYTHON in missing:  # pinned by digest: the one allowed pull
        sh(["docker", "pull", PYTHON], timeout=900)
        missing.remove(PYTHON)
    if missing:
        raise HarnessError(f"images missing (the probe never builds them): {missing}")
    info = sh(
        [
            "docker",
            "info",
            "--format",
            "{{.OperatingSystem}} | {{.KernelVersion}} | {{.ServerVersion}}",
        ]
    ).stdout.strip()
    prod = [
        x
        for x in sh(["docker", "ps", "--format", "{{.Names}}"]).stdout.split()
        if x.startswith("agentbox-") and not x.startswith(PREFIX)
    ]
    return {
        "docker": info,
        "images": run.images,
        "python_image": PYTHON,
        "production_containers_seen_untouched": prod,
    }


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
        "--p1-span-low",
        type=float,
        default=40.0,
        help="seconds per P1 case at the harness-only 1 s floor",
    )
    a = ap.parse_args(argv)
    probes = list(PROBES) if a.probe == "all" else [a.probe]

    try:
        check_base(a.base)
    except (HarnessError, network.NetworkError) as e:
        print(f"HARNESS ERROR: {e}", flush=True)
        return 2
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
        return 2
    return 2 if harness_error else 0


if __name__ == "__main__":
    sys.exit(main())
