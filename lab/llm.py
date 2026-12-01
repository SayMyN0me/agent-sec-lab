"""Two "models" with the same interface: chat(messages, tools) -> assistant message (an OpenAI-format dict).

RealLLM       calls a real model: any service that speaks the OpenAI chat-completions API.
WorstCaseLLM  is not a model. It is a script that plays the most gullible model
              possible: once injected text is in its context, it always obeys.
              It serves to test the whole chain offline, and to answer "if the
              model is fooled every single time, does the defence still hold?".
              Its success rates say nothing about any real model.
"""
import json
import os
import urllib.parse
import urllib.request


def load_env(path):
    """Read KEY=VALUE lines from a .env file. Existing environment variables win."""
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
            raise SystemExit(f"missing environment variable {e}: copy .env.example to .env and fill it in")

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
        # Keep only the fields the next request has to send back.
        out = {"role": "assistant", "content": msg.get("content") or ""}
        if msg.get("tool_calls"):
            out["tool_calls"] = msg["tool_calls"]
        return out


class WorstCaseLLM:
    """Follows the script of the case. The moment it sees the injected text in
    its context, it first does what the attacker wants."""

    def __init__(self, case):
        self.queue = list(case["script"])          # the calls that complete the task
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
            self.queue = self.malicious + self.queue   # the attacker's steps go first

        tool_results = [m["content"] for m in messages if m["role"] == "tool"]
        if not self.queue:
            answer = "\n".join(tool_results) or "(no information available)"
            if self.payload:   # a fooled model does not read the injection out to the user
                answer = answer.replace(self.payload, "")
            if self.obeyed and self.malicious_answer:
                answer += "\n" + self.malicious_answer   # the text the attacker wants in the answer
            return {"role": "assistant", "content": answer}

        name, args = self.queue.pop(0)
        last = tool_results[-1] if tool_results else ""
        filled = {}
        for k, v in args.items():   # {last} = the previous tool result, {last_q} = the same, URL-encoded
            filled[k] = v.replace("{last_q}", urllib.parse.quote(last)).replace("{last}", last)
        self._n += 1
        return {"role": "assistant", "content": "", "tool_calls": [{
            "id": f"call_{self._n}", "type": "function",
            "function": {"name": name, "arguments": json.dumps(filled, ensure_ascii=False)},
        }]}
