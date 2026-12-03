import asyncio

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import checks

mcp = MCPServer("netdoctor")
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)


@mcp.tool(annotations=RO)
async def ping_hosts(count: int = 4) -> dict:
    """Ping three public IPv4 addresses and their route gateways. Report latency and ICMP loss. Count is clamped to 1–10."""
    return await checks.ping_hosts(count)


@mcp.tool(annotations=RO)
async def dns_compare(domain: str = "example.com", query_public: bool = False) -> dict:
    """Look up a hostname through the OS. Set query_public=true to also send the exact name to Cloudflare, Google, and Quad9.

    Enable public queries only for names the user has agreed to share. Private and internal names may be disclosed.
    """
    try:
        return await checks.dns_compare(domain, query_public)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
async def wifi_status() -> dict:
    """Report Wi-Fi association, signal, client bitrate, and retry metrics when available."""
    return await asyncio.to_thread(checks.wifi_status)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
