"""Live health checks for the moving parts that aren't obvious from the UI.

Each check returns a name, status and message."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import List, Tuple


_PROC_NET_TCP = Path("/proc/net/tcp")


def _is_listening(port: int) -> bool:
    """True if any local IPv4 socket is in LISTEN state on `port`."""
    try:
        text = _PROC_NET_TCP.read_text()
    except OSError:
        return False
    hex_port = f"{port:04X}"
    # Format: sl  local_address  rem_address  st  …
    # local_address is "IP:PORT" hex; state 0A = LISTEN.
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4:
            continue
        local, state = cols[1], cols[3]
        if state.upper() == "0A" and local.endswith(":" + hex_port):
            return True
    return False


def _output(*args: str) -> str | None:
    try:
        result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout


def _service_active(svc: str) -> bool:
    output = _output("sudo", "-n", "/usr/bin/systemctl", "is-active", svc)
    return output is not None and output.strip() == "active"


def _nft_set_count(set_name: str) -> int | None:
    output = _output("sudo", "-n", "/usr/sbin/nft", "list", "set", "inet", "gateway", set_name)
    if output is None:
        return None
    import re
    return len(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", output))


def _ip_rule_present() -> bool:
    return "fwmark 0x1 lookup 100" in (_output("ip", "rule") or "")


def _ip_route_present() -> bool:
    return "local default" in (_output("ip", "route", "show", "table", "100") or "")


def tor_health(tor_trans_port: int = 9040) -> List[Tuple[str, str, str]]:
    """Returns a list of (name, level, message) tuples for the Tor pipeline."""
    out: List[Tuple[str, str, str]] = []

    # `tor.service` on Debian is just a placeholder; `tor@default.service` is
    # the unit that actually listens. Check both — the meaningful one is
    # tor@default.
    real_active = _service_active("tor@default")
    if real_active:
        out.append(("Tor service", "ok", "tor@default running"))
    elif _service_active("tor"):
        out.append(("Tor service", "warn",
                    "tor.service active but tor@default isn't — placeholder running, no daemon"))
    else:
        out.append(("Tor service", "err", "not running — turn it on in Settings"))

    if _is_listening(tor_trans_port):
        out.append((f"TransPort :{tor_trans_port}", "ok", "listening"))
    else:
        out.append((f"TransPort :{tor_trans_port}", "err",
                    "not listening — Tor isn't ready to accept marked traffic"))

    if _ip_rule_present():
        out.append(("Policy route", "ok", "fwmark 0x1 → table 100"))
    else:
        out.append(("Policy route", "err",
                    "missing — run `sudo ./install.sh --module 30-tor`"))

    if _ip_route_present():
        out.append(("Tor route", "ok", "default via lo in table 100"))
    else:
        out.append(("Tor route", "err",
                    "missing — table 100 has no default route"))

    peers_n = _nft_set_count("tor_peers")
    hosts_n = _nft_set_count("tor_hosts")
    if peers_n is None or hosts_n is None:
        out.append(("nft sets", "err", "nft tor_peers / tor_hosts unreachable"))
    else:
        total = peers_n + hosts_n
        if total == 0:
            out.append(("nft sets", "warn",
                        "no peers or hosts marked for Tor — toggle one and Apply"))
        else:
            out.append(("nft sets", "ok",
                        f"{peers_n} peer(s) and {hosts_n} host(s) marked"))

    return out
