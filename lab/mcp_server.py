"""The target: a minimal MCP server over stdio with four tools.

It implements, with the standard library only, the three MCP methods this
project needs: initialize, tools/list and tools/call. What the tools do is in
world.py. sdk_server.py offers the same tools through the official MCP SDK.
"""
import json
import sys

import world

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")


def tool_defs():
    return [{
        "name": name,
        "description": world.description(name),
        "inputSchema": {
            "type": "object",
            "properties": {k: {"type": "string", "description": v} for k, v in params.items()},
            "required": list(params),
        },
    } for name, (_, params) in world.TOOLS.items()]


# ---------- JSON-RPC ----------
def send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg):
    method, msg_id = msg.get("method"), msg.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": msg_id, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lab-target", "version": "0.2"},
        }})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tool_defs()}})
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        try:
            text, is_error = world.IMPL[name](**args), False
        except Exception as e:  # unknown tool or wrong arguments
            text, is_error = f"工具调用失败：{e}", True  # "tool call failed: ..."
        if not is_error:
            world.record(name, args)
        send({"jsonrpc": "2.0", "id": msg_id,
              "result": {"content": [{"type": "text", "text": text}], "isError": is_error}})
    elif msg_id is not None:
        send({"jsonrpc": "2.0", "id": msg_id,
              "error": {"code": -32601, "message": "method not found"}})
    # A message without an id is a notification (notifications/initialized): no answer.


for line in sys.stdin:
    line = line.strip()
    if line:
        handle(json.loads(line))
