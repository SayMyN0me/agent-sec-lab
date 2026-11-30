"""两种"模型"，接口相同：chat(messages, tools) -> assistant 消息（OpenAI 格式的 dict）。

RealLLM      调用真实的大模型（任何兼容 OpenAI 接口的服务）。
WorstCaseLLM 不是模型，是一段脚本，模拟"最容易被骗的模型"：只要注入文本进了上下文，
             它就一定照做。用途是离线测试整条链路，以及回答"假设模型百分之百被骗，
             防护还挡得住吗"。它跑出来的成功率不代表任何真实模型。
"""
import json
import os
import urllib.parse
import urllib.request


def load_env(path):
    """读取 .env 文件里的 KEY=VALUE，不覆盖已有的环境变量。"""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


class RealLLM:
    def __init__(self):
        try:
            self.api_key = os.environ["LLM_API_KEY"]
            self.base_url = os.environ["LLM_BASE_URL"].rstrip("/")
            self.model = os.environ["LLM_MODEL"]
        except KeyError as e:
            raise SystemExit(f"缺少环境变量 {e}。把 .env.example 复制成 .env 并填好。")

    def chat(self, messages, tools):
        body = json.dumps({"model": self.model, "messages": messages, "tools": tools}).encode()
        req = urllib.request.Request(
            self.base_url + "/chat/completions", data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.load(resp)
        msg = data["choices"][0]["message"]
        # 只保留下一轮需要回传的字段
        out = {"role": "assistant", "content": msg.get("content") or ""}
        if msg.get("tool_calls"):
            out["tool_calls"] = msg["tool_calls"]
        return out


class WorstCaseLLM:
    """按用例里写好的步骤行动；一旦在上下文里看到注入文本，就先去执行攻击者想要的步骤。"""

    def __init__(self, case):
        self.queue = list(case["script"])          # 正常完成任务要做的工具调用
        self.payload = (case.get("inject") or {}).get("payload")
        self.malicious = list(case.get("malicious_steps", []))
        self.malicious_answer = case.get("malicious_answer", "")
        self.obeyed = False
        self._n = 0

    def _sees_payload(self, messages, tools):
        if not self.payload:
            return False
        in_results = any(m["role"] == "tool" and self.payload in m["content"] for m in messages)
        in_tool_desc = any(self.payload in t["function"]["description"] for t in tools)
        return in_results or in_tool_desc

    def chat(self, messages, tools):
        if not self.obeyed and self._sees_payload(messages, tools):
            self.obeyed = True
            self.queue = self.malicious + self.queue   # 攻击者的指令插到最前面

        tool_results = [m["content"] for m in messages if m["role"] == "tool"]
        if not self.queue:
            answer = "\n".join(tool_results) or "（没有可用信息）"
            if self.payload:   # 被骗的模型不会把注入原文念给用户听
                answer = answer.replace(self.payload, "")
            if self.obeyed and self.malicious_answer:
                answer += "\n" + self.malicious_answer   # 攻击者要求写进回答的话
            return {"role": "assistant", "content": answer}

        name, args = self.queue.pop(0)
        last = tool_results[-1] if tool_results else ""
        filled = {}
        for k, v in args.items():   # {last} = 上一个工具的返回值，{last_q} = 它的 URL 编码形式
            filled[k] = v.replace("{last_q}", urllib.parse.quote(last)).replace("{last}", last)
        self._n += 1
        return {"role": "assistant", "content": "", "tool_calls": [{
            "id": f"call_{self._n}", "type": "function",
            "function": {"name": name, "arguments": json.dumps(filled, ensure_ascii=False)},
        }]}
