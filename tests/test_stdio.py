import json
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


# The real MCP server runs in the child with deterministic probe results.
FIXTURE_SERVER = """
from netdoctor import checks, server

checks._route_to = lambda ip: {"interface": "eth0", "gateway": "192.0.2.1"}
checks._ping_one = lambda label, ip, count, dev: {
    "target": label, "ip": ip, "sent": count, "received": count, "loss_pct": 0
}
checks._system_resolve = lambda domain: {"ips": ["192.0.2.2"], "status": "resolved", "ms": 1}
checks._query_a = lambda ip, domain: {"ips": ["192.0.2.2"], "rcode": 0, "ms": 2}
checks._read_text = lambda path: ""
checks._wifi_interfaces = lambda proc: []
server.main()
"""


def test_stdio_roundtrip():
    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-c", FIXTURE_SERVER])
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                assert set(tools) == {"ping_hosts", "dns_compare", "wifi_status"}
                assert tools["dns_compare"].input_schema["properties"]["query_public"]["default"] is False
                assert tools["dns_compare"].annotations.open_world_hint
                assert not tools["wifi_status"].annotations.open_world_hint

                async def call(name, args):
                    result = await session.call_tool(name, args)
                    assert not result.is_error, result.content
                    return json.loads(result.content[0].text)

                ping = await call("ping_hosts", {"count": 99})
                assert ping["gateway_found"]
                assert len(ping["results"]) == 4
                assert all(entry["sent"] == 10 and entry["loss_pct"] == 0 for entry in ping["results"])
                assert ping["results"][1]["route"] == {"interface": "eth0", "gateway": "192.0.2.1"}

                dns = await call("dns_compare", {"domain": "example.com.", "query_public": True})
                assert dns["public_queried"]
                assert set(dns["resolvers"]) == {"system", "cloudflare", "google", "quad9"}
                assert dns["notes"] == ["All resolvers returned identical IPv4 address sets"]

                private = await call("dns_compare", {"domain": "printer"})
                assert not private["public_queried"]
                assert set(private["resolvers"]) == {"system"}

                wifi = await call("wifi_status", {})
                assert wifi == {"available": False, "error": "no wireless interface found"}

                invalid = await session.call_tool("dns_compare", {"domain": "bad domain"})
                assert invalid.is_error
                assert "Enter a DNS hostname" in invalid.content[0].text

    anyio.run(go)
