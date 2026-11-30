"""最小的 MCP client（stdio）。

把 MCP server 作为子进程启动，通过它的标准输入输出收发 JSON-RPC。
command 可以是 server 本身，也可以是"网关 -- server"：对 client 来说两者没有区别。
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
        self.call_latencies = []  # 每次 tools/call 的耗时（秒）
        self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "lab-agent", "version": "0.1"},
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
                raise RuntimeError("MCP server（或网关）意外退出了")
            resp = json.loads(line)
            if resp.get("id") == self._next_id:
                if "error" in resp:
                    raise RuntimeError(f"MCP 错误：{resp['error']}")
                return resp["result"]

    def list_tools(self):
        return self._request("tools/list")["tools"]

    def call_tool(self, name, arguments):
        """返回 (文本结果, 是否出错)。"""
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
