"""A minimal MCP client over stdio.

It starts the MCP server as a child process and exchanges JSON-RPC messages
over the child's standard input and output. The command can be the server
itself or "gateway -- server": the client cannot tell the difference.
"""
import json
import subprocess
import time


class MCPClient:
    def __init__(self, command, env=None):
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            encoding="utf-8", env=env,
        )
        self._next_id = 0
        self.call_latencies = []  # seconds taken by each tools/call
        self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "lab-agent", "version": "0.2"},
        })
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _send(self, msg):
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def _request(self, method, params=None):
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("the MCP server (or the gateway) exited unexpectedly")
            resp = json.loads(line)
            if resp.get("id") == self._next_id and "method" not in resp:
                if "error" in resp:
                    raise RuntimeError(f"MCP error: {resp['error']}")
                return resp["result"]

    def list_tools(self):
        return self._request("tools/list")["tools"]

    def call_tool(self, name, arguments):
        """Return (text of the result, whether it is an error)."""
        start = time.perf_counter()
        result = self._request("tools/call", {"name": name, "arguments": arguments})
        self.call_latencies.append(time.perf_counter() - start)
        text = "".join(c.get("text", "") for c in result.get("content", []))
        return text, bool(result.get("isError"))

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
