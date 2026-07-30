"""
Windows Firewall Live Collector
Reads real firewall data: profile status, rules, blocked/allowed connections,
WFP event logs, and suspicious outbound traffic.
"""

import json
import platform
import subprocess
import time
from datetime import datetime, timezone

import psutil

WIN = platform.system() == "Windows"

C2_PORTS = {4444, 1337, 9001, 31337, 6666, 5555, 2222, 1234, 3333, 14444, 8886}
PRIVATE_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "::1", "fe80",
)


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in PRIVATE_PREFIXES)


def _run(cmd: list, timeout: int = 10) -> str:
    try:
        return subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, timeout=timeout
        ).decode(errors="ignore").strip()
    except Exception:
        return ""


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Profile Status ─────────────────────────────────────────────────────────────

def get_profiles() -> list[dict]:
    """Returns status of Domain, Private, Public firewall profiles."""
    profiles = []
    if not WIN:
        return [{"name": "N/A", "enabled": True, "note": "Linux/macOS — no WFP"}]

    out = _run(["netsh", "advfirewall", "show", "allprofiles"])
    if not out:
        return [{"name": "unknown", "enabled": None, "error": "netsh unavailable"}]

    current: dict = {}
    for line in out.splitlines():
        line = line.strip()
        if "Profile Settings:" in line:
            if current:
                profiles.append(current)
            name = line.replace("Profile Settings:", "").strip()
            current = {"name": name, "enabled": None, "inbound_action": "—", "outbound_action": "—"}
        elif "State" in line and "ON" in line.upper():
            current["enabled"] = True
        elif "State" in line and "OFF" in line.upper():
            current["enabled"] = False
        elif "Inbound connections" in line:
            current["inbound_action"] = line.split()[-1]
        elif "Outbound connections" in line:
            current["outbound_action"] = line.split()[-1]
    if current:
        profiles.append(current)

    return profiles if profiles else [{"name": "unknown", "enabled": None}]


# ── Rule Summary ───────────────────────────────────────────────────────────────

def get_rule_summary() -> dict:
    """Returns count of enabled/disabled rules and top 20 enabled inbound block rules."""
    if not WIN:
        return {"total": 0, "enabled": 0, "disabled": 0, "block_rules": []}

    # Count all rules
    out_all = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"])
    total = out_all.count("Rule Name:")
    enabled = out_all.count("Enabled:                              Yes")
    disabled = out_all.count("Enabled:                              No")

    # Get inbound block rules via PowerShell for richer data
    ps_cmd = (
        "Get-NetFirewallRule | Where-Object {$_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' "
        "-and $_.Action -eq 'Block'} | Select-Object -First 20 DisplayName,Action,Direction,Profile "
        "| ConvertTo-Json -Compress"
    )
    ps_out = _run(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=15)
    block_rules = []
    if ps_out:
        try:
            raw = json.loads(ps_out)
            if isinstance(raw, dict):
                raw = [raw]
            for r in (raw or []):
                block_rules.append({
                    "name":      r.get("DisplayName", "—"),
                    "action":    r.get("Action", "—"),
                    "direction": r.get("Direction", "—"),
                    "profile":   r.get("Profile", "—"),
                })
        except Exception:
            pass

    return {
        "total":       total,
        "enabled":     enabled,
        "disabled":    disabled,
        "block_rules": block_rules,
    }


# ── WFP Drop Events (Event ID 5157) ───────────────────────────────────────────

def get_wfp_drops(limit: int = 30) -> list[dict]:
    """Reads Windows Filtering Platform drop events (5157) from Security log."""
    if not WIN:
        return []

    try:
        out = subprocess.check_output(
            ["wevtutil", "qe", "Security",
             "/q:*[System[(EventID=5157)]]",
             f"/c:{limit}", "/rd:true", "/f:text"],
            stderr=subprocess.DEVNULL, timeout=10
        ).decode(errors="ignore")
    except Exception:
        return []

    drops = []
    current: dict = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Event["):
            if current.get("src_ip"):
                drops.append(current)
            current = {"ts": _ts(), "direction": "—", "src_ip": "—", "dst_ip": "—",
                       "src_port": 0, "dst_port": 0, "protocol": "—", "process": "—"}
        elif "Date:" in line:
            try:
                current["ts"] = line.split("Date:")[-1].strip()
            except Exception:
                pass
        elif "Source Address:" in line:
            current["src_ip"] = line.split(":")[-1].strip()
        elif "Destination Address:" in line:
            current["dst_ip"] = line.split(":")[-1].strip()
        elif "Source Port:" in line:
            try:
                current["src_port"] = int(line.split(":")[-1].strip())
            except Exception:
                pass
        elif "Destination Port:" in line:
            try:
                current["dst_port"] = int(line.split(":")[-1].strip())
            except Exception:
                pass
        elif "Protocol:" in line:
            proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
            raw = line.split(":")[-1].strip()
            current["protocol"] = proto_map.get(raw, raw)
        elif "Application Name:" in line:
            app = line.split(":")[-1].strip()
            current["process"] = app.split("\\")[-1] if "\\" in app else app
        elif "Direction:" in line:
            raw = line.split(":")[-1].strip()
            current["direction"] = "Inbound" if raw == "%%14592" else "Outbound" if raw == "%%14593" else raw

    if current.get("src_ip") and current["src_ip"] != "—":
        drops.append(current)

    return drops[:limit]


# ── Suspicious Outbound Connections ───────────────────────────────────────────

def get_suspicious_outbound() -> list[dict]:
    """Uses psutil to find outbound connections to C2/suspicious ports."""
    suspicious = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return []

    for c in conns:
        if not c.raddr:
            continue
        rip   = c.raddr.ip
        rport = c.raddr.port
        if _is_private(rip):
            continue
        if c.status == "ESTABLISHED" and rport in C2_PORTS:
            try:
                proc = psutil.Process(c.pid)
                pname = proc.name()
                pcmd  = " ".join(proc.cmdline())[:150]
            except Exception:
                pname, pcmd = "unknown", ""
            suspicious.append({
                "src_ip":   c.laddr.ip if c.laddr else "—",
                "src_port": c.laddr.port if c.laddr else 0,
                "dst_ip":   rip,
                "dst_port": rport,
                "status":   c.status,
                "process":  pname,
                "cmdline":  pcmd,
                "pid":      c.pid,
                "severity": "critical",
                "reason":   f"Outbound to known C2 port {rport}",
            })

    return suspicious


# ── Active Connections Summary ─────────────────────────────────────────────────

def get_active_connections(limit: int = 50) -> list[dict]:
    """Returns all ESTABLISHED connections with process info."""
    result = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return []

    for c in conns:
        if c.status != "ESTABLISHED" or not c.raddr:
            continue
        try:
            pname = psutil.Process(c.pid).name() if c.pid else "—"
        except Exception:
            pname = "—"
        result.append({
            "src_ip":   c.laddr.ip   if c.laddr else "—",
            "src_port": c.laddr.port if c.laddr else 0,
            "dst_ip":   c.raddr.ip,
            "dst_port": c.raddr.port,
            "protocol": "TCP",
            "status":   c.status,
            "process":  pname,
            "pid":      c.pid,
            "is_private": _is_private(c.raddr.ip),
            "is_suspicious": c.raddr.port in C2_PORTS and not _is_private(c.raddr.ip),
        })

    result.sort(key=lambda x: (not x["is_suspicious"], x["is_private"]))
    return result[:limit]


# ── Repeated Attack IPs ────────────────────────────────────────────────────────

def get_repeated_attackers(drops: list[dict]) -> list[dict]:
    """Counts repeated source IPs from WFP drop events."""
    counts: dict = {}
    for d in drops:
        ip = d.get("src_ip", "—")
        if ip and ip not in ("—", "::1", "127.0.0.1") and not _is_private(ip):
            counts[ip] = counts.get(ip, 0) + 1

    return sorted(
        [{"ip": ip, "count": c, "severity": "high" if c >= 5 else "medium"}
         for ip, c in counts.items() if c >= 2],
        key=lambda x: x["count"], reverse=True
    )[:10]


# ── Main snapshot ──────────────────────────────────────────────────────────────

def get_firewall_snapshot() -> dict:
    """Full firewall live snapshot — called by the API endpoint."""
    t0 = time.time()

    profiles    = get_profiles()
    rules       = get_rule_summary()
    wfp_drops   = get_wfp_drops(limit=30)
    suspicious  = get_suspicious_outbound()
    connections = get_active_connections(limit=50)
    attackers   = get_repeated_attackers(wfp_drops)

    any_profile_off = any(p.get("enabled") is False for p in profiles)
    status = "critical" if suspicious else ("high" if any_profile_off else "clean")

    return {
        "timestamp":          _ts(),
        "collection_ms":      round((time.time() - t0) * 1000),
        "firewall_status":    status,
        "profiles":           profiles,
        "rule_summary":       rules,
        "wfp_drops":          wfp_drops,
        "suspicious_outbound": suspicious,
        "active_connections": connections,
        "repeated_attackers": attackers,
        "summary": {
            "profiles_enabled":   sum(1 for p in profiles if p.get("enabled")),
            "profiles_disabled":  sum(1 for p in profiles if p.get("enabled") is False),
            "total_rules":        rules["total"],
            "block_rules":        len(rules["block_rules"]),
            "wfp_drops_recent":   len(wfp_drops),
            "suspicious_outbound": len(suspicious),
            "repeated_attackers": len(attackers),
        },
    }
