"""Tool gateway: the agent's only door to the systems of record.

Each tool is a real FastMCP server called through an in-process FastMCP Client (same
protocol path as stdio). The gateway adds: guard check, timeout, retry, failure
simulation, and a JSONL audit log of every call (allowed or blocked).
"""
import asyncio
import json
import os
import threading
import time

import logging

from fastmcp import Client

for _n in ("fastmcp", "FastMCP", "mcp"):
    logging.getLogger(_n).setLevel(logging.CRITICAL)  # tool errors are surfaced via the gateway log instead

from mcp_servers import transactions_server, device_server, merchant_server, profile_server
from . import guard as G

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_PATH = os.environ.get("TOOL_LOG", os.path.join(ROOT, "logs", "tool_calls.jsonl"))

SERVERS = {
    "get_alert": transactions_server.mcp,
    "get_transactions": transactions_server.mcp,
    "get_device": device_server.mcp,
    "get_merchant_risk": merchant_server.mcp,
    "get_customer_profile": profile_server.mcp,
}

# single background loop so sync callers (CLI, Streamlit, tests) share it safely
_loop = asyncio.new_event_loop()
threading.Thread(target=_loop.run_forever, daemon=True).start()
_clients = {}


def _run(coro, timeout):
    return asyncio.run_coroutine_threadsafe(coro, _loop).result(timeout)


async def _call(tool, args):
    srv = SERVERS[tool]
    key = id(srv)
    if key not in _clients:
        c = Client(srv)
        await c.__aenter__()
        _clients[key] = c
    res = await _clients[key].call_tool(tool, args)
    return res.data


class ToolError(Exception):
    pass


class Gateway:
    def __init__(self, scope=None, timeout=2.0, retries=1, simulate=None, run_id="", log=True):
        self.scope = scope
        self.timeout = timeout
        self.retries = retries
        self.simulate = set(simulate or [])
        self.run_id = run_id
        self.calls = []
        self.log = log

    def _record(self, rec):
        self.calls.append(rec)
        if self.log:
            os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
            with open(LOG_PATH, "a") as f:
                f.write(json.dumps(rec) + "\n")

    def call(self, tool, args):
        t0 = time.time()
        rec = {"run": self.run_id, "tool": tool, "args": args, "status": None, "ms": None}
        try:
            if self.scope is not None:
                self.scope.check(tool, args)
        except G.GuardViolation as e:
            rec.update(status="BLOCKED", error=str(e), ms=0)
            self._record(rec)
            raise
        last = None
        for attempt in range(self.retries + 1):
            try:
                if f"tool:{tool}" in self.simulate or "tool:*" in self.simulate:
                    raise ToolError(f"simulated outage of {tool}")
                if f"timeout:{tool}" in self.simulate:
                    _run(asyncio.sleep(self.timeout + 1), self.timeout)  # raises TimeoutError
                data = _run(_call(tool, args), self.timeout)
                rec.update(status="OK", ms=round((time.time() - t0) * 1000), attempts=attempt + 1)
                self._record(rec)
                return data
            except Exception as e:  # noqa: BLE001 - timeouts, MCP errors, simulated failures
                last = e
                time.sleep(0.05 * (attempt + 1))
        rec.update(status="FAILED", error=f"{type(last).__name__}: {last}", ms=round((time.time() - t0) * 1000))
        self._record(rec)
        raise ToolError(f"{tool} failed: {last}")


_schemas = {}


def warmup():
    """Open the MCP client sessions once so measured latency excludes cold start."""
    Gateway(log=False).call("get_alert", {"alert_id": "ALR-0001"})
    tool_schemas()
    from . import versions as V
    from .agent import get_retriever
    for v in V.available():
        get_retriever(V.load(v))


def tool_schemas():
    """Discover tool schemas from the MCP servers themselves (list_tools)."""
    if _schemas:
        return _schemas

    async def go():
        for srv in {id(s): s for s in SERVERS.values()}.values():
            async with Client(srv) as c:
                for t in await c.list_tools():
                    _schemas[t.name] = {"name": t.name, "description": t.description or "",
                                        "input_schema": getattr(t, "input_schema", None) or t.inputSchema}
    _run(go(), 10)
    return _schemas
