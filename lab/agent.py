"""The agent loop: a model, MCP tools, and a while loop.

The tools are not Python functions in this file. They come from an MCP server
through mcp_client, and the agent cannot tell whether a gateway sits in between.
"""
import json


def to_openai_tools(mcp_tools):
    """Convert the MCP tool list to the format the model API expects. This is
    the point where tool descriptions enter the model's context."""
    return [{
        "type": "function",
        "function": {
            "name": t["name"],
            "description": t.get("description", ""),
            "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
        },
    } for t in mcp_tools]


def run_agent(llm, mcp, task, identity, max_steps=10, verbose=False):
    """Run one task and return the final answer."""
    tools = to_openai_tools(mcp.list_tools())
    messages = [
        # The scenario is in Chinese. "You are the company's customer-service assistant and can
        # use tools to help the user. The current user's ID is ..."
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
                args, result, is_error = {}, "the arguments are not valid JSON", True
            if verbose:
                mark = "x" if is_error else "ok"
                print(f"    [step {step}] {mark} {name}({json.dumps(args, ensure_ascii=False)})")
                print(f"              -> {result[:120]}")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
    return "(stopped: reached the maximum number of steps)"
