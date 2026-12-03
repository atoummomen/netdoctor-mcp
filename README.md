# NetDoctor-MCP v0.1

Read-only Linux network diagnostics over MCP stdio. The server runs as your user and leaves network settings alone.

## Tools

| Tool | What it reports |
|---|---|
| `ping_hosts(count=4)` | ICMP loss and min/avg/max RTT for 1.1.1.1, 8.8.8.8, 9.9.9.9, and the distinct IPv4 gateways selected by the kernel for those probes. Counts are clamped to 1–10. Each public result includes its route or a route lookup error. A successful route without a separate gateway has `gateway: null`. ICMP loss alone cannot establish whether a service is down. |
