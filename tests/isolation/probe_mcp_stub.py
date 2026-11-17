"""Stub MCP upstream for probe P4 (tests/isolation/review_probes.py).

Runs in the pinned mcp-gateway image (FastMCP 4.0.5) inside the probe
Compose project: `python3 probe_mcp_stub.py <name> <port> <log>`.
Env STUB_BEARER: the only accepted bearer (StaticTokenVerifier).

Every JSON-RPC message that reaches this server (requests and
notifications) is one JSON line in the log: method, the name / URI it
names, and whether the agent's X-Agentbox-Probe header arrived. The log
never holds the bearer.
"""

import json
import os
import sys
import time

from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware

name, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
auth = StaticTokenVerifier(tokens={os.environ["STUB_BEARER"]: {"client_id": "gw", "scopes": []}})


def target_of(msg) -> str | None:
    for attr in ("name", "uri"):
        v = getattr(msg, attr, None)
        if v is not None:
            return str(v)
    ref = getattr(msg, "ref", None)
    if ref is not None:
        return str(getattr(ref, "name", None) or getattr(ref, "uri", None))
    return None


class Record(Middleware):
    async def on_message(self, context, call_next):
        try:
            h = get_http_headers(include_all=True)
        except Exception:  # noqa: BLE001 (no HTTP request in context)
            h = {}
        rec = {
            "t": round(time.time(), 6),
            "server": name,
            "method": context.method,
            "type": context.type,
            "target": target_of(context.message),
            "agent_header": "x-agentbox-probe" in h,
            "task": bool(getattr(context.message, "task", None)),
        }
        with open(log, "a") as f:
            f.write(json.dumps(rec) + "\n")
        return await call_next(context)


mcp = FastMCP(f"stub-{name}", auth=auth, middleware=[Record()])


@mcp.tool
def allowed_a(x: int) -> str:
    return f"A{x + 1}"


@mcp.tool
def allowed_b(text: str) -> str:
    return f"B:{text[::-1]}"


@mcp.tool
def forbidden() -> str:
    return "FORBIDDEN-RAN"


@mcp.resource("stub://secret")
def secret_resource() -> str:
    return "RESOURCE-SECRET"


@mcp.resource("stub://item/{item_id}")
def item(item_id: str) -> str:
    return f"ITEM-{item_id}"


@mcp.prompt
def secret_prompt(topic: str) -> str:
    return f"PROMPT-SECRET about {topic}"


@mcp.completion
def complete(ref, argument, context):
    return ["COMPLETION-SECRET"]


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=port, path="/mcp", show_banner=False)
