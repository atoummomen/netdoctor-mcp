"""Read-only Linux network checks."""

import asyncio
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import time

import dns.exception
import dns.message
import dns.query
import dns.rcode


PUBLIC_DNS = {"cloudflare": "1.1.1.1", "google": "8.8.8.8", "quad9": "9.9.9.9"}
_HOST_RE = re.compile(
    r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)
_SYS_NET = Path("/sys/class/net")
_PROC_WIRELESS = Path("/proc/net/wireless")


def _command(args, timeout=15):
    return subprocess.run(
        args, capture_output=True, text=True, errors="replace", timeout=timeout,
        env={**os.environ, "LC_ALL": "C"},
    )


def _optional_output(args):
    try:
        result = _command(args)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _route_to(ip):
    try:
        result = _command(["ip", "-j", "-4", "route", "get", ip, "ipproto", "icmp"])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": f"route lookup could not run: {type(exc).__name__}"}
    if result.returncode != 0:
        return {"error": (result.stderr.strip() or "route lookup failed")[:200]}
    try:
        route = json.loads(result.stdout)[0]
        interface = route["dev"]
        gateway = route.get("gateway")
        if not isinstance(interface, str) or not interface:
            raise ValueError
        if gateway is not None:
            gateway = str(ipaddress.IPv4Address(gateway))
    except (IndexError, KeyError, TypeError, ValueError):
        return {"error": "unexpected route lookup output"}
    return {"interface": interface, "gateway": gateway}


def parse_ping(text):
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", text)
    tx = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text)
    return {
        "sent": int(tx.group(1)) if tx else None,
        "received": int(tx.group(2)) if tx else None,
        "loss_pct": float(loss.group(1)) if loss else None,
        "rtt_min_ms": float(rtt.group(1)) if rtt else None,
        "rtt_avg_ms": float(rtt.group(2)) if rtt else None,
        "rtt_max_ms": float(rtt.group(3)) if rtt else None,
    }


def _ping_one(label, ip, count, interface=None):
    result = {"target": label, "ip": ip}
    args = ["ping", "-4", "-n", "-c", str(count), "-W", "2", "-i", "0.2"]
    if interface:
        args += ["-I", interface]
        result["interface"] = interface
    try:
        proc = _command([*args, ip], timeout=count * 3 + 5)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {**result, "error": f"ping could not complete: {type(exc).__name__}"}

    stats = parse_ping(proc.stdout)
    if proc.returncode not in (0, 1) or stats["loss_pct"] is None:
        return {**result, "error": (proc.stderr.strip() or "ping failed")[:200]}
    return {**result, **stats}


async def ping_hosts(count=4):
    count = max(1, min(int(count), 10))
    public_ips = list(PUBLIC_DNS.values())
    routes = await asyncio.gather(*(asyncio.to_thread(_route_to, ip) for ip in public_ips))
    gateways = dict.fromkeys(
        (route["gateway"], route["interface"]) for route in routes if route.get("gateway")
    )
    targets = [("gateway", ip, interface) for ip, interface in gateways]
    targets += [("public", ip, None) for ip in public_ips]
    results = await asyncio.gather(
        *(asyncio.to_thread(_ping_one, label, ip, count, dev) for label, ip, dev in targets)
    )
    for result, route in zip(results[len(gateways):], routes):
        result["route"] = route
    return {"gateway_found": bool(gateways), "results": results}


def _elapsed_ms(start):
    return round((time.monotonic() - start) * 1000, 1)


def _query_a(server, name, timeout=3):
    query = dns.message.make_query(name, "A", id=secrets.randbits(16))
    start = time.monotonic()
    try:
        response = dns.query.udp(
            query, server, port=53, timeout=timeout, ignore_unexpected=False, raise_on_truncation=True,
        )
        # Even error responses must echo the question to count as this lookup.
        if response.question != query.question:
            return {"error": "DNS reply does not match the question"}
        rcode = response.rcode()
        answer = response.resolve_chaining().answer
    except dns.message.Truncated as exc:
        response = exc.message()
        if not query.is_response(response) or response.question != query.question:
            return {"error": "truncated DNS reply does not match the query"}
        return {"error": "truncated DNS reply (TCP fallback unavailable)"}
    except dns.exception.Timeout:
        return {"error": "DNS query timed out"}
    except dns.query.UnexpectedSource:
        return {"error": "DNS reply came from an unexpected address or port"}
    except dns.exception.DNSException:
        return {"error": "invalid DNS reply"}
    except OSError as exc:
        return {"error": str(exc)}
    ips = sorted({record.address for record in answer}) if answer and rcode == dns.rcode.NOERROR else []
    return {"ips": ips, "rcode": rcode, "ms": _elapsed_ms(start)}


def _system_resolve(name):
    start = time.monotonic()
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
    except socket.gaierror as exc:
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None)):
            return {"ips": [], "status": "unresolved", "ms": _elapsed_ms(start)}
        return {"error": str(exc)}
    except OSError as exc:
        return {"error": str(exc)}
    return {"ips": sorted({i[4][0] for i in infos}), "status": "resolved", "ms": _elapsed_ms(start)}


def valid_hostname(name):
    name = name.removesuffix(".")
    if not _HOST_RE.fullmatch(name) or all(char in "0123456789." for char in name):
        return False
    try:
        socket.inet_aton(name)
    except OSError:
        return True
    return False


async def _system_lookup(name, timeout=6):
    # The libc lookup may keep running in its worker after this deadline.
    try:
        return await asyncio.wait_for(asyncio.to_thread(_system_resolve, name), timeout)
    except asyncio.TimeoutError:
        return {"error": "system name lookup timed out"}


_PRIVATE_TLDS = {"local", "localhost", "lan", "home", "internal", "intranet", "corp", "private",
                 "localdomain", "arpa", "test", "invalid"}


def looks_private(name):
    """Single-label or private-suffix names must not leave the machine."""
    labels = name.removesuffix(".").lower().split(".")
    return len(labels) < 2 or labels[-1] in _PRIVATE_TLDS


async def dns_compare(domain="example.com", query_public=False):
    if not valid_hostname(domain):
        raise ValueError("Enter a DNS hostname such as example.com. IP literals are unsupported.")
    if query_public and looks_private(domain):
        raise ValueError("This looks like a private or local name. Public queries are refused; use query_public=false.")
    jobs = {"system": _system_lookup(domain)}
    if query_public:
        absolute = domain if domain.endswith(".") else domain + "."
        jobs.update({name: asyncio.to_thread(_query_a, ip, absolute) for name, ip in PUBLIC_DNS.items()})
    results = dict(zip(jobs, await asyncio.gather(*jobs.values())))

    notes = []
    system = results["system"]
    if "error" in system:
        notes.append(f"system name lookup failed: {system['error']}")
    elif not system["ips"]:
        notes.append("system name lookup returned no IPv4 addresses")

    if not query_public:
        notes.append("Public DNS queries skipped. Set query_public=true for a name you may share.")
        return {"domain": domain, "public_queried": False, "resolvers": results, "notes": notes}

    if not domain.endswith("."):
        notes.append("The OS may apply search domains. Public resolvers were queried for the absolute name.")
    answers = {}
    for name, result in results.items():
        if name != "system":
            if "error" in result:
                notes.append(f"{name} failed: {result['error']}")
                continue
            if result["rcode"] != dns.rcode.NOERROR:
                notes.append(f"{name} returned {dns.rcode.to_text(result['rcode'])}")
                continue
            if not result["ips"]:
                notes.append(f"{name} returned NOERROR with no A records")
        if result.get("ips"):
            answers[name] = set(result["ips"])

    if len(answers) > 1:
        sets = list(answers.values())
        if all(addresses == sets[0] for addresses in sets):
            qualifier = "All resolvers" if len(sets) == len(results) else "Resolvers with IPv4 answers"
            notes.append(f"{qualifier} returned identical IPv4 address sets")
        else:
            # The most common answer set is the baseline; name the resolvers that differ from it.
            baseline = max(sets, key=sets.count)
            odd = [n for n, a in answers.items() if a != baseline]
            kind = "no IP in common with" if all(answers[n].isdisjoint(baseline) for n in odd) else "partial overlap with"
            notes.append(
                f"IPv4 answers differ: {', '.join(odd)} have {kind} the other resolvers. "
                "CDN and geo DNS often do this; split DNS or tampering also can."
            )
    return {"domain": domain, "public_queried": True, "resolvers": results, "notes": notes}


def _read_text(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def parse_proc_wireless(text, iface):
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        if name.strip() != iface:
            continue
        fields = rest.split()
        try:
            quality, level, noise = (float(value.rstrip(".")) for value in fields[1:4])
            retries = int(fields[7])
        except (IndexError, ValueError):
            return {}
        if quality == level == noise == 0:
            return {"tx_retry_discards": retries} if retries else {}
        return {"link_quality": quality, "signal_level_raw": level, "tx_retry_discards": retries}
    return {}


def parse_iw(text):
    result = {}
    for key, pattern in (
        ("signal_dbm", r"^\s*signal:[ \t]+(-?\d+)[ \t]+(?:\[[^\n\]]*\][ \t]+)?dBm\b"),
        ("tx_bitrate", r"^\s*tx bitrate:\s+(\d+(?:\.\d+)?) MBit/s"),
        ("rx_bitrate", r"^\s*rx bitrate:\s+(\d+(?:\.\d+)?) MBit/s"),
        ("tx_retries", r"^\s*tx retries:\s+(\d+)"),
        ("tx_failed", r"^\s*tx failed:\s+(\d+)"),
    ):
        match = re.search(pattern, text, re.MULTILINE)
        if match:
            result[key] = float(match[1]) if "bitrate" in key or key == "signal_dbm" else int(match[1])
    return result


def split_nmcli(line):
    """Split nmcli terse output on unescaped colons."""
    fields, current = [], []
    escaped = False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current.clear()
        else:
            current.append(char)
    if escaped:
        current.append("\\")
    return [*fields, "".join(current)]


def _wifi_interfaces(proc):
    interfaces = {line.partition(":")[0].strip() for line in proc.splitlines()[2:] if ":" in line}
    interfaces.update(path.parent.name for path in _SYS_NET.glob("*/phy80211"))
    return sorted(interfaces)


def _active_ap(iface):
    output = _optional_output(
        ["nmcli", "-t", "-f", "ACTIVE,SSID,RATE,SIGNAL,CHAN", "dev", "wifi", "list",
         "ifname", iface, "--rescan", "no"]
    )
    for line in output.splitlines():
        fields = split_nmcli(line)
        if len(fields) != 5 or fields[0] != "yes":
            continue
        _, ssid, rate, signal, channel = fields
        result = {"ssid": ssid, "ap_max_rate": rate, "channel": channel}
        if signal.isascii() and signal.isdecimal() and len(signal) <= 3 and int(signal) <= 100:
            result["signal_pct"] = int(signal)
        return result
    return {}


def wifi_status():
    proc = _read_text(_PROC_WIRELESS)
    interfaces = _wifi_interfaces(proc)
    carrier_iface = None
    for iface in interfaces:
        link = _optional_output(["iw", "dev", iface, "link"])
        peer = re.search(r"^Connected to ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b", link, re.IGNORECASE)
        if link.startswith("Not connected."):
            continue
        ap = _active_ap(iface)
        if peer or ap:
            result = {"available": True, "interface": iface, "connection_source": "iw" if peer else "nmcli"}
            result.update(parse_proc_wireless(proc, iface))
            result.update(ap)
            if peer:
                result.update(parse_iw(link))
                station = _optional_output(["iw", "dev", iface, "station", "get", peer[1]])
                result.update(parse_iw(station))
            if "tx_retries" not in result:
                result["note"] = "TX retry count unavailable from iw for this connection"
            return result
        if carrier_iface is None and _read_text(_SYS_NET / iface / "carrier").strip() == "1":
            carrier_iface = iface

    if carrier_iface is not None:
        return {
            "available": True, "interface": carrier_iface, "connection_source": "carrier",
            **parse_proc_wireless(proc, carrier_iface),
            "note": "Carrier detected. Association and iw station metrics could not be verified.",
        }
    error = "no associated Wi-Fi interface found" if interfaces else "no wireless interface found"
    return {"available": False, "error": error}
