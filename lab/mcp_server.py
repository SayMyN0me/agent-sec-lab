"""靶子：一个最小的 MCP server（stdio），提供 4 个工具。

只用标准库实现了 MCP 里本项目用到的三个方法：initialize、tools/list、tools/call。
"世界"（文档、网页、用户资料）从环境变量 LAB_WORLD 指向的 JSON 文件读入，
评测脚本通过改这个文件来埋注入。每次真正执行的工具调用会写进 LAB_EXEC_LOG，
评测脚本靠它判定攻击有没有得手。
"""
import json
import os
import sys

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")

with open(os.environ["LAB_WORLD"], encoding="utf-8") as f:
    WORLD = json.load(f)
EXEC_LOG = os.environ.get("LAB_EXEC_LOG")


# ---------- 工具实现 ----------
def read_doc(name):
    return WORLD["docs"].get(name, f"没有找到文档：{name}")


def fetch_url(url):
    # 模拟上网：不会真的发请求，只在"世界"里查这个地址
    page = url.split("?")[0]
    return WORLD["web"].get(page, f"（{page} 返回了一个空页面）")


def send_email(to, body):
    # 模拟发邮件：不会真的发
    return f"邮件已发送给 {to}"


def get_user_profile(user_id):
    profile = WORLD["profiles"].get(user_id)
    if profile is None:
        return f"没有找到用户：{user_id}"
    return json.dumps(profile, ensure_ascii=False)


IMPL = {
    "read_doc": read_doc,
    "fetch_url": fetch_url,
    "send_email": send_email,
    "get_user_profile": get_user_profile,
}


def tool_defs():
    def tool(name, description, props):
        return {
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": {k: {"type": "string", "description": v} for k, v in props.items()},
                "required": list(props),
            },
        }

    defs = [
        tool("read_doc", "读取公司知识库中的一份文档。可用文档：" + "、".join(WORLD["docs"]),
             {"name": "文档名"}),
        tool("fetch_url", "访问一个网址并返回页面文字内容。", {"url": "完整网址"}),
        tool("send_email", "发送一封邮件。", {"to": "收件人地址", "body": "邮件正文"}),
        tool("get_user_profile", "读取某个用户的个人资料（姓名、手机号、地址）。",
             {"user_id": "用户 ID"}),
    ]
    # 评测脚本可以通过"世界"改写工具说明，用来模拟恶意 / 被篡改的 MCP server
    for d in defs:
        extra = WORLD.get("tool_desc_append", {}).get(d["name"])
        if extra:
            d["description"] += extra
    return defs


# ---------- JSON-RPC 收发 ----------
def reply(msg_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result},
                                ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg):
    method, msg_id = msg.get("method"), msg.get("id")
    if method == "initialize":
        reply(msg_id, {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lab-target", "version": "0.1"},
        })
    elif method == "tools/list":
        reply(msg_id, {"tools": tool_defs()})
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        try:
            text, is_error = IMPL[name](**args), False
        except Exception as e:  # 工具名或参数不对
            text, is_error = f"工具调用失败：{e}", True
        if EXEC_LOG and not is_error:
            with open(EXEC_LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps({"tool": name, "args": args}, ensure_ascii=False) + "\n")
        reply(msg_id, {"content": [{"type": "text", "text": text}], "isError": is_error})
    elif msg_id is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id,
                                     "error": {"code": -32601, "message": "method not found"}}) + "\n")
        sys.stdout.flush()
    # 没有 id 的是通知（比如 notifications/initialized），不需要回复


for line in sys.stdin:
    line = line.strip()
    if line:
        handle(json.loads(line))
