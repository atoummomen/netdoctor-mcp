"""Read-only Linux network checks."""

import json
import os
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
    route = json.loads(result.stdout)[0]
    return {"interface": route["dev"], "gateway": route.get("gateway")}
