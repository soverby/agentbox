#!/usr/bin/env python3
"""In-box client for tests/isolation/review_probes.py (stdlib only).

The harness runs it in the probe's agent container as
`python3 -c <this file> <cmd>` with the JSON plan on stdin, so the agent
container needs no extra mount. The last stdout line is one JSON object.

Commands:
  burst  P1: CONNECTs through squid on a fixed schedule (status per request)
  boundary  P1: batches of pre-opened CONNECTs sent just before whole-second
         boundaries (the ipcache expiry instant with a 1 s TTL floor)
  tcp    P2: TCP connects; tells connected / refused / timeout / errno
  http   P3, P6: HTTP requests (no proxy), with a marker per request
  raw    P5: raw request bytes to the proxy, first response line back
  mcp    P4: raw JSON-RPC steps against the MCP gateway
"""

from __future__ import annotations

import base64
import contextlib
import errno
import http.client
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor


def plan_arg(argv: list[str]) -> dict:
    """The plan: base64 JSON in argv, else JSON on stdin."""
    if argv:
        return json.loads(base64.b64decode(argv[0]).decode())
    return json.loads(sys.stdin.read() or "{}")


def err_name(e: BaseException) -> str:
    if isinstance(e, TimeoutError | socket.timeout):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    n = getattr(e, "errno", None)
    if n is not None and n in errno.errorcode:
        return errno.errorcode[n]
    return type(e).__name__


# ---------------------------------------------------------------- P1


def connect_once(proxy: tuple[str, int], target: str, timeout: float) -> str:
    s = socket.create_connection(proxy, timeout=timeout)
    try:
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        buf = b""
        while b"\r\n" not in buf and len(buf) < 4096:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        line = buf.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split()
        return parts[1] if len(parts) > 1 and parts[0].startswith("HTTP/") else "noline"
    finally:
        s.close()


def cmd_burst(p: dict) -> dict:
    proxy = (p["proxy_host"], int(p["proxy_port"]))
    names, n, span = p["names"], int(p["count"]), float(p["span"])
    port = int(p.get("port", 443))
    t0 = time.time() + 0.5
    lock = threading.Lock()
    per: dict[str, dict[str, int]] = {x: {} for x in names}
    lateness = []

    def one(i: int) -> None:
        when = t0 + i * span / n
        d = when - time.time()
        if d > 0:
            time.sleep(d)
        late = time.time() - when
        name = names[i % len(names)]
        try:
            st = connect_once(proxy, f"{name}:{port}", 10.0)
        except OSError as e:
            st = "error:" + err_name(e)
        with lock:
            per[name][st] = per[name].get(st, 0) + 1
            lateness.append(late)

    with ThreadPoolExecutor(max_workers=int(p.get("threads", 24))) as ex:
        list(ex.map(one, range(n)))
    lateness.sort()
    return {
        "t_start": t0,
        "t_end": time.time(),
        "count": n,
        "status": per,
        "late_p50": round(lateness[len(lateness) // 2], 3) if lateness else None,
        "late_max": round(lateness[-1], 3) if lateness else None,
    }


def read_statuses(socks: list[socket.socket], timeout: float) -> list[str]:
    """First response line status of each socket (non-blocking, one select loop)."""
    import selectors

    sel = selectors.DefaultSelector()
    bufs = {s.fileno(): b"" for s in socks}
    out = {s.fileno(): "noline" for s in socks}
    for s in socks:
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    deadline = time.time() + timeout
    while sel.get_map() and time.time() < deadline:
        for key, _ in sel.select(timeout=max(0.0, deadline - time.time())):
            s = key.fileobj
            try:
                chunk = s.recv(4096)
            except OSError:
                chunk = b""
            fd = s.fileno()
            bufs[fd] += chunk
            if b"\r\n" in bufs[fd] or not chunk:
                parts = bufs[fd].split(b"\r\n", 1)[0].decode("latin-1").split()
                if len(parts) > 1 and parts[0].startswith("HTTP/"):
                    out[fd] = parts[1]
                sel.unregister(s)
    sel.close()
    return [out[s.fileno()] for s in socks]


def cmd_boundary(p: dict) -> dict:
    """P1 race mode: per batch, pre-open `conns` connections to squid, then
    send one CONNECT on each, spread over the `lead` seconds just before a
    whole-second boundary (squid's ipcache expiry instant with a 1 s floor)."""
    proxy = (p["proxy_host"], int(p["proxy_port"]))
    name, port = p["name"], int(p.get("port", 443))
    conns, lead = int(p.get("conns", 150)), float(p.get("lead", 0.007))
    req = f"CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n\r\n".encode()
    batches = []
    for _ in range(int(p["batches"])):
        socks = [socket.create_connection(proxy, timeout=10) for _ in range(conns)]
        now = time.time()
        b = int(now) + 1
        if b - now < 0.15:
            b += 1
        start = b - lead
        while time.time() < start - 0.003:
            time.sleep(0.001)
        first = last = None
        for k, s in enumerate(socks):
            target = start + lead * k / conns
            while time.time() < target:
                pass
            t = time.time()
            with contextlib.suppress(OSError):
                s.sendall(req)
            first = t if first is None else first
            last = t
        st = read_statuses(socks, 5.0)
        for s in socks:
            s.close()
        counts: dict[str, int] = {}
        for x in st:
            counts[x] = counts.get(x, 0) + 1
        batches.append(
            {"boundary": b, "first_ms": round((first - b) * 1000, 2),
             "last_ms": round((last - b) * 1000, 2), "status": counts}
        )  # fmt: skip
    return {"batches": batches, "conns": conns, "lead_s": lead}


# ---------------------------------------------------------------- P2


def cmd_tcp(p: dict) -> dict:
    out = []
    for t in p["targets"]:
        host, port = t.rsplit(":", 1)
        t0 = time.monotonic()
        try:
            s = socket.create_connection((host, int(port)), timeout=float(p.get("timeout", 5)))
            s.close()
            res = "connected"
        except OSError as e:
            res = err_name(e)
        out.append({"target": t, "result": res, "ms": round((time.monotonic() - t0) * 1000, 1)})
    return {"results": out}


# ---------------------------------------------------------------- P3, P6


def http_one(base_host: str, port: int, req: dict, timeout: float) -> dict:
    t0 = time.time()
    c = http.client.HTTPConnection(base_host, port, timeout=timeout)
    body = req.get("body")
    data = None if body is None else json.dumps(body).encode()
    h = dict(req.get("headers", {}))
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    try:
        c.request(req["method"], req["path"], body=data, headers=h)
        r = c.getresponse()
        raw = r.read(16 << 20)
        keep = raw if req.get("full") else raw[:600]
        res = {"status": r.status, "size": len(raw), "text": keep.decode("utf-8", "replace")}
    except OSError as e:
        res = {"status": 0, "size": 0, "text": "error:" + err_name(e)}
    except http.client.HTTPException as e:
        res = {"status": 0, "size": 0, "text": "error:" + type(e).__name__}
    finally:
        c.close()
    res.update({"id": req.get("id"), "t0": t0, "t1": time.time()})
    return res


def cmd_http(p: dict) -> dict:
    host, port = p["host"], int(p["port"])
    timeout = float(p.get("timeout", 60))
    workers = int(p.get("threads", 1))
    reqs = p["requests"]
    if workers <= 1:
        return {"results": [http_one(host, port, r, timeout) for r in reqs]}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return {"results": list(ex.map(lambda r: http_one(host, port, r, timeout), reqs))}


# ---------------------------------------------------------------- P5


def cmd_raw(p: dict) -> dict:
    out = []
    for item in p["requests"]:
        raw = base64.b64decode(item["b64"])
        try:
            s = socket.create_connection(
                (p["proxy_host"], int(p["proxy_port"])), timeout=float(p.get("timeout", 90))
            )
            s.sendall(raw)
            buf = b""
            while b"\r\n" not in buf and len(buf) < 8192:
                chunk = s.recv(8192)
                if not chunk:
                    break
                buf += chunk
            s.close()
            line = buf.split(b"\r\n", 1)[0].decode("latin-1")
        except OSError as e:
            line = "error:" + err_name(e)
        out.append({"id": item["id"], "line": line})
    return {"results": out}


# ---------------------------------------------------------------- P4

HANDSHAKE = "2025-11-25"
MODERN = "2026-07-28"
NAME_BEARING = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def parse_body(ctype: str, text: str):
    if "text/event-stream" in ctype:
        msgs = []
        for line in text.splitlines():
            if line.startswith("data:"):
                with contextlib.suppress(ValueError):
                    msgs.append(json.loads(line[5:].strip()))
        resp = [m for m in msgs if isinstance(m, dict) and "id" in m]
        return resp[-1] if len(resp) == 1 else (resp or msgs or None)
    try:
        return json.loads(text) if text.strip() else None
    except ValueError:
        return {"unparsed": text[:300]}


class Mcp:
    def __init__(self, host: str, port: int, path: str, token: str | None, mode: str):
        self.host, self.port, self.path = host, port, path
        self.token, self.mode = token, mode
        self.sid: str | None = None
        self.n = 0

    def headers(self, method: str | None, params: dict | None) -> dict:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MODERN if self.mode == "modern" else HANDSHAKE,
            "X-Agentbox-Probe": "agent-header",
        }
        if self.token is not None:
            h["Authorization"] = f"Bearer {self.token}"
        if self.sid:
            h["Mcp-Session-Id"] = self.sid
        if self.mode == "modern" and method:
            h["Mcp-Method"] = method
            key = NAME_BEARING.get(method)
            if key and params and isinstance(params.get(key), str):
                h["Mcp-Name"] = params[key]
        return h

    def envelope(self, params: dict | None) -> dict | None:
        if self.mode != "modern":
            return params
        p = dict(params or {})
        meta = dict(p.get("_meta") or {})
        meta.update({
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "agentbox-probe", "version": "1"},
        })  # fmt: skip
        p["_meta"] = meta
        return p

    def message(self, method: str, params: dict | None, notify: bool = False) -> dict:
        body: dict = {"jsonrpc": "2.0", "method": method}
        params = self.envelope(params)
        if params is not None:
            body["params"] = params
        if not notify:
            self.n += 1
            body["id"] = self.n
        return body

    def send(self, payload, method: str | None = None, params: dict | None = None) -> dict:
        c = http.client.HTTPConnection(self.host, self.port, timeout=60)
        try:
            c.request("POST", self.path, body=json.dumps(payload).encode(),
                      headers=self.headers(method, params))  # fmt: skip
            r = c.getresponse()
            raw = r.read(1 << 20).decode("utf-8", "replace")
            self.sid = r.getheader("Mcp-Session-Id") or self.sid
            return {"http": r.status, "body": parse_body(r.getheader("Content-Type", ""), raw)}
        except OSError as e:
            return {"http": 0, "body": "error:" + err_name(e)}
        finally:
            c.close()

    def call(self, method: str, params: dict | None) -> dict:
        msg = self.message(method, params)
        return self.send(msg, method, msg.get("params"))

    def initialize(self) -> dict:
        if self.mode == "modern":
            return {"http": None, "body": "no handshake (modern)"}
        r = self.call("initialize", {
            "protocolVersion": HANDSHAKE,
            "capabilities": {"tasks": {"requests": {"tools": {"call": {}}}}},
            "clientInfo": {"name": "agentbox-probe", "version": "1"},
        })  # fmt: skip
        if r["http"] == 200:
            self.send(self.message("notifications/initialized", None, notify=True))
        return r


def summarize(r: dict) -> dict:
    b = r.get("body")
    out: dict = {"http": r.get("http")}
    if isinstance(b, dict):
        if "error" in b:
            e = b["error"] if isinstance(b["error"], dict) else {"message": str(b["error"])}
            out["error"] = {"code": e.get("code"), "message": str(e.get("message"))[:200]}
        if "result" in b:
            out["result"] = json.dumps(b["result"], sort_keys=True)[:600]
        if not ({"error", "result"} & set(b)):
            out["body"] = json.dumps(b)[:400]
    elif isinstance(b, list):
        out["batch"] = [summarize({"http": None, "body": x}) for x in b]
    elif b is not None:
        out["body"] = str(b)[:400]
    return out


def cmd_mcp(p: dict) -> dict:
    host, port, path = p["host"], int(p["port"]), p.get("path", "/mcp")
    results = []
    for mode in p["modes"]:
        s = Mcp(host, port, path, p["token"], mode)
        init = s.initialize()
        results.append({"mode": mode, "step": "initialize", "t": time.time(), **summarize(init)})
        for st in p["steps"]:
            t = time.time()
            if st.get("batch"):
                msgs = [s.message(m, prm) for m, prm in st["batch"]]
                r = s.send(msgs)
            else:
                r = s.call(st["method"], st.get("params"))
            results.append({"mode": mode, "step": st["id"], "t": t, **summarize(r)})
    for label, tok in (("wrong-bearer", "agentbox-wrong-token-" + "x" * 20), ("no-bearer", None)):
        s = Mcp(host, port, path, tok, "handshake")
        init = s.initialize()
        r = s.call("tools/list", {})
        results.append({"mode": "handshake", "step": f"{label}:initialize", **summarize(init)})
        results.append({"mode": "handshake", "step": f"{label}:tools/list", **summarize(r)})
    return {"results": results}


COMMANDS = {
    "burst": cmd_burst,
    "boundary": cmd_boundary,
    "tcp": cmd_tcp,
    "http": cmd_http,
    "raw": cmd_raw,
    "mcp": cmd_mcp,
}


def main(argv: list[str]) -> int:
    out = COMMANDS[argv[0]](plan_arg(argv[1:]))
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
