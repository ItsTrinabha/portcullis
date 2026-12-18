"""Put Portcullis in front of any MCP server that talks over stdio.

    portcullis mcp --task "Summarise my inbox" -- npx some-mcp-server

The proxy drops tools whose descriptions contain injected instructions, checks each
tools/call before the server sees it, and cleans each result before the agent sees it.
MCP does not carry the user's task, so pass it with --task to turn on the checks that need it.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from portcullis.gateway import Gateway

_LIMIT = 16 * 1024 * 1024


class McpFilter:
    """Message logic, kept apart from the pipes so it can be tested alone."""

    def __init__(self, gateway: Gateway, task: str | None = None, role: str = "standard"):
        self.gw = gateway
        self.session = gateway.open_session(task, role).id
        self.pending: dict[str, tuple[str, str]] = {}
        self.hidden: set[str] = set()

    @staticmethod
    def _refuse(id_: Any, text: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": id_,
            "result": {"isError": True, "content": [{"type": "text", "text": text}]},
        }

    def from_client(self, msg: dict[str, Any]) -> tuple[dict | None, dict | None]:
        """Return (message for the server, reply for the client)."""
        method, id_ = msg.get("method"), msg.get("id")
        if method == "tools/call":
            params = msg.get("params") or {}
            name, args = str(params.get("name", "")), params.get("arguments") or {}
            if name in self.hidden:
                return None, self._refuse(id_, f"Portcullis: tool '{name}' has a poisoned description.")
            d, _ = self.gw.check_call(self.session, name, args)
            if d.action != "allow":
                word = "blocked" if d.action == "block" else "held, because it needs a person's approval"
                return None, self._refuse(id_, f"Portcullis: call {word}. {'; '.join(d.reasons)}")
            self.pending[json.dumps(id_)] = ("call", name)
        elif method == "tools/list":
            self.pending[json.dumps(id_)] = ("list", "")
        return msg, None

    def from_server(self, msg: dict[str, Any]) -> dict[str, Any]:
        if "method" in msg or "id" not in msg:
            return msg
        kind, name = self.pending.pop(json.dumps(msg["id"]), ("", ""))
        result = msg.get("result")
        if kind == "call" and "error" in msg:
            err = msg["error"]
            err["message"] = self._clean(name, str(err.get("message", "")))
            err.pop("data", None)
        elif kind == "call" and isinstance(result, dict):
            for part in result.get("content") or []:
                if isinstance(part.get("text"), str):
                    part["text"] = self._clean(name, part["text"])
                inner = part.get("resource")
                if isinstance(inner, dict) and isinstance(inner.get("text"), str):
                    inner["text"] = self._clean(name, inner["text"])
            if "structuredContent" in result:
                result["structuredContent"] = self._clean_json(name, result["structuredContent"])
        elif kind == "list" and isinstance(result, dict):
            result["tools"] = [t for t in result.get("tools", []) if self._tool_ok(t)]
        return msg

    def _clean(self, tool: str, text: str) -> str:
        return self.gw.check_result(self.session, tool, text).text

    def _clean_json(self, tool: str, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: self._clean_json(tool, v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._clean_json(tool, v) for v in value]
        return self._clean(tool, value) if isinstance(value, str) and value else value

    def _tool_ok(self, tool: dict[str, Any]) -> bool:
        text = [str(tool.get("description", ""))]
        stack: list[Any] = [tool.get("inputSchema")]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if isinstance(node.get("description"), str):
                    text.append(node["description"])
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        det = self.gw.detector.inspect("\n".join(text))
        if det.flagged:
            self.hidden.add(str(tool.get("name")))
            self.gw.audit.append(
                "tool_hidden",
                self.session,
                tool=tool.get("name"),
                action="block",
                score=det.score,
                excerpt=det.excerpt,
            )
        return not det.flagged


async def serve(command: list[str], filt: McpFilter) -> int:
    loop = asyncio.get_running_loop()
    proc = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=_LIMIT
    )
    assert proc.stdin and proc.stdout

    def send_client(msg: Any) -> None:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    async def client_to_server() -> None:
        while line := await loop.run_in_executor(None, sys.stdin.readline):
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):  # JSON-RPC batches are refused, not passed through unchecked
                send_client(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "batches not supported"},
                    }
                )
                continue
            forward, reply = filt.from_client(msg)
            if reply is not None:
                send_client(reply)
            if forward is not None:
                proc.stdin.write((json.dumps(forward) + "\n").encode())
                await proc.stdin.drain()
        proc.stdin.close()

    async def server_to_client() -> None:
        while line := await proc.stdout.readline():
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                send_client(filt.from_server(msg))

    reader = asyncio.create_task(client_to_server())
    await server_to_client()
    reader.cancel()
    return await proc.wait()
