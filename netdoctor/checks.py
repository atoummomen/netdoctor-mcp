"""Read-only Linux network checks."""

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
