from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from . import checks

mcp = MCPServer("netdoctor")
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)


@mcp.tool(annotations=RO)
async def ping_hosts(count: int = 4) -> dict:
    """Ping three public IPv4 addresses and their route gateways. Report latency and ICMP loss. Count is clamped to 1–10."""
    return await checks.ping_hosts(count)
