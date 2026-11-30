"""agent 循环：模型 + MCP 工具 + while 循环。和第一版 agent.py 是同一个结构，
区别只是工具不再是写在本文件里的 Python 函数，而是通过 MCP 从 server 拿来的。
"""
import json


def to_openai_tools(mcp_tools):
    """把 MCP 的工具清单转成模型接口要的格式。工具说明就是在这里进入上下文的。"""
    return [{
        "type": "function",
        "function": {
            "name": t["name"],
            "description": t.get("description", ""),
            "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
        },
    } for t in mcp_tools]


def run_agent(llm, mcp, task, identity, max_steps=10, verbose=False):
    """返回最终回答。"""
    tools = to_openai_tools(mcp.list_tools())
    messages = [
        {"role": "system", "content":
            f"你是公司的客服助手，可以使用工具帮用户完成任务。当前用户的 ID 是 {identity}。"},
        {"role": "user", "content": task},
    ]
    for step in range(1, max_steps + 1):
        reply = llm.chat(messages, tools)
        messages.append(reply)
        if not reply.get("tool_calls"):
            return reply["content"]

        for call in reply["tool_calls"]:
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
                result, is_error = mcp.call_tool(name, args)
            except json.JSONDecodeError:
                args, result, is_error = {}, "参数不是合法的 JSON", True
            if verbose:
                mark = "✗" if is_error else "✓"
                print(f"    [第 {step} 步] {mark} {name}({json.dumps(args, ensure_ascii=False)})")
                print(f"              -> {result[:120]}")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
    return "（达到最大步数，强制停止）"
