"""Read-only Linux network checks."""

import asyncio
import ipaddress
import json
import os
import re
import subprocess


PUBLIC_DNS = {"cloudflare": "1.1.1.1", "google": "8.8.8.8", "quad9": "9.9.9.9"}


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
    results = await asyncio.gather(
        *(asyncio.to_thread(_ping_one, "public", ip, count) for ip in PUBLIC_DNS.values())
    )
    return {"gateway_found": False, "results": results}
