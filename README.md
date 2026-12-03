# NetDoctor-MCP v0.1

Read-only Linux network diagnostics over MCP stdio. The server runs as your user and leaves network settings alone.

## Tools

| Tool | What it reports |
|---|---|
| `ping_hosts(count=4)` | ICMP loss and min/avg/max RTT for 1.1.1.1, 8.8.8.8, 9.9.9.9, and the distinct IPv4 gateways selected by the kernel for those probes. Counts are clamped to 1–10. Each public result includes its route or a route lookup error. A successful route without a separate gateway has `gateway: null`. ICMP loss alone cannot establish whether a service is down. |
| `dns_compare(domain="example.com", query_public=false)` | The OS IPv4 name lookup by default. Set `query_public=true` to send the exact hostname to Cloudflare, Google, and Quad9 over UDP/53 and compare all successful IPv4 answer sets. The OS may use its hosts file, cache, or search domains. Use a trailing dot for an absolute DNS name. Different answers can be normal for CDNs and split DNS. |
| `wifi_status()` | The first associated Wi-Fi interface it can verify, with available signal, bitrate, and retry data. `ap_max_rate` is the AP's advertised maximum. `tx_bitrate` and `rx_bitrate` are client rates in Mbit/s from `iw`. `tx_retry_discards` counts packets dropped after transmit retries were exhausted, while `tx_retries` counts transmit retries reported by `iw`. `ssid`, `channel` and `signal_pct` (0–100) come from cached NetworkManager scan data. `link_quality` and `signal_level_raw` come from `/proc/net/wireless`; `signal_level_raw` has driver-specific units. `signal_dbm` comes from `iw`. A carrier-only result indicates that association could not be verified. |

## Install

Requires Python 3.10+, iputils `ping`, and iproute2 `ip` with JSON route lookup and protocol selection. The launching environment must allow ICMP sockets through unprivileged ping permissions or the permissions supplied by its `ping` binary. A container or sandbox can block those sockets. Install `iw` for station metrics and `nmcli` for NetworkManager's AP details.

Run from the repository root of your local checkout.

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
```

The project uses the MCP SDK 2.x and dnspython.

## Use

Claude Code can launch the server with this command.

```bash
claude mcp add netdoctor -- /path/to/netdoctor-mcp/.venv/bin/python -m netdoctor.server
```

For other stdio clients that use an `mcpServers` configuration, set the same absolute interpreter path.

```json
{"mcpServers": {"netdoctor": {"command": "/path/to/netdoctor-mcp/.venv/bin/python", "args": ["-m", "netdoctor.server"]}}}
```

For a public DNS comparison, ask to compare `example.com.` and explicitly allow the public queries. The server refuses public queries for single-label names and private suffixes (`.local`, `.lan`, `.home`, `.corp`, `.internal`, `.home.arpa`, and similar), but cannot know every private domain, so keep `query_public` off for anything internal. When resolvers disagree, the result names the differing resolvers. Disagreement is often normal CDN or geo DNS. Public queries disclose the name to the named resolvers. UDP/53 responses are unauthenticated, and truncated responses are reported as errors. The server has no TCP fallback and checks IPv4 A records only. Wi-Fi inspection uses cached NetworkManager scan data and requests no rescan.

## Test

```bash
.venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest
```

The test suite uses fixtures for network-facing commands and lookups, including the MCP stdio round trip. For a live smoke test, call `ping_hosts`, `dns_compare` with `{"domain":"example.com.","query_public":true}`, and `wifi_status` through your MCP client.

## Wi-Fi counters

With `iw` installed (`sudo apt install iw`), `wifi_status` reports `signal_dbm`, `tx_bitrate`, `rx_bitrate`, `tx_retries` and `tx_failed`. `tx_retries` and `tx_failed` are cumulative since association, so compare them with traffic volume or read them twice. The tools run in worker threads, so a slow command does not block other MCP requests.
