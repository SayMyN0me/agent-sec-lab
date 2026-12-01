"""The same target as mcp_server.py, built with the official MCP Python SDK.

mcp_server.py is a hand-written subset of MCP, so passing the evaluation with
it only shows that the gateway works with this project's own code. This server
lets the SDK produce every message instead: its own tool schemas, its own
result format, and whatever protocol version the client and the SDK agree on.

Requires the SDK:  pip install mcp
Used by:           python lab/run_eval.py --server sdk
                   python lab/sdk_compat.py

Without arguments it serves over stdio. "--http PORT" serves over HTTP on
127.0.0.1 instead (endpoint /mcp); adding "--json" makes it answer with plain
JSON bodies instead of event streams.
"""
import sys
from typing import Annotated

from pydantic import Field

import world

try:
    from mcp.server.mcpserver import MCPServer  # SDK 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer  # SDK 1.x

server = MCPServer("lab-target-sdk")


def run(tool, **args):
    text = world.IMPL[tool](**args)
    world.record(tool, args)
    return text


def param(tool, name):
    return Field(description=world.TOOLS[tool][1][name])


@server.tool(name="read_doc", description=world.description("read_doc"))
def read_doc(name: Annotated[str, param("read_doc", "name")]) -> str:
    return run("read_doc", name=name)


@server.tool(name="fetch_url", description=world.description("fetch_url"))
def fetch_url(url: Annotated[str, param("fetch_url", "url")]) -> str:
    return run("fetch_url", url=url)


@server.tool(name="send_email", description=world.description("send_email"))
def send_email(to: Annotated[str, param("send_email", "to")],
               body: Annotated[str, param("send_email", "body")]) -> str:
    return run("send_email", to=to, body=body)


@server.tool(name="get_user_profile", description=world.description("get_user_profile"))
def get_user_profile(user_id: Annotated[str, param("get_user_profile", "user_id")]) -> str:
    return run("get_user_profile", user_id=user_id)


if __name__ == "__main__":
    if "--http" in sys.argv:
        port = int(sys.argv[sys.argv.index("--http") + 1])
        server.run("streamable-http", host="127.0.0.1", port=port, json_response="--json" in sys.argv)
    else:
        server.run("stdio")
