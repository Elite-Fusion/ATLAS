"""
ATLAS Login Monitor API
GET  /login/live        — full live login snapshot for THIS machine
GET  /login/events      — last N structured login events from Security log
GET  /login/stats       — aggregated stats (counts by type/severity)
"""

import socket
import subprocess
import platform
from datetime import datetime, timezone

import psutil
from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from app.network.machine_profile import get_profile
from app.db.writer import supabase

router = APIRouter(prefix="/login", tags=["login"])

MY_HOSTNAME = socket.gethostname()
try:
    MY_IP = socket.gethostbyname(MY_HOSTNAME)
except Exception:
    MY_IP = "127.0.0.1"

WIN = platform.system() == "Windows"


def _run(cmd: list) -> str:
    try:
        return subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, timeout=8
        ).decode(errors="ignore")
    except Exception:
        return ""


# ── Helpers ───────────────────────────────────────────────────────────────────

def _active_sessions() -> list:
    sessions = []
    now_hour = datetime.now().hour
    known = {u.lower() for u in get_profile().get("local_users", [])}
    for u in psutil.users():
        uname = u.name.lower()
        after_hours = not (8 <= now_hour < 20)
        sessions.append({
            "user":        u.name,
            "terminal":    u.terminal or "local",
            "host":        u.host or MY_IP,
            "started":     datetime.fromtimestamp(u.started).strftime("%H:%M:%S") if u.started else "—",
            "known_user":  (uname in known) if known else True,
            "after_hours": after_hours,
            "risk": (
                "critical" if (known and uname not in known) else
                "medium"   if after_hours else
                "low"
            ),
        })
    return sessions


def _local_accounts() -> list:
    accounts = []
    if WIN:
        # Use WMIC for reliable account enumeration — avoids net user footer garbage
        out = _run(["wmic", "useraccount", "get", "name", "/format:list"])
        if out:
            for line in out.splitlines():
                line = line.strip()
                if line.lower().startswith("name="):
                    name = line.split("=", 1)[1].strip()
                    if name:
                        accounts.append({"username": name, "source": "wmic"})
        else:
            # Fallback: net user — only take lines between the two dashed separators
            out2 = _run(["net", "user"])
            lines = out2.splitlines()
            # Find the two "---" separator lines
            sep_indices = [i for i, l in enumerate(lines) if "---" in l]
            if len(sep_indices) >= 2:
                start, end = sep_indices[0] + 1, sep_indices[1]
                for line in lines[start:end]:
                    for name in line.split():
                        name = name.strip()
                        # Skip empty, dashes, and known footer fragments
                        if name and not name.startswith("-") and len(name) > 1:
                            accounts.append({"username": name, "source": "net_user"})
    else:
        out = _run(["cut", "-d:", "-f1", "/etc/passwd"])
        for name in out.splitlines():
            if name.strip():
                accounts.append({"username": name.strip(), "source": "passwd"})
    return accounts


def _password_policy() -> dict:
    if not WIN:
        return {}
    out = _run(["net", "accounts"])
    policy: dict = {}
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        # net accounts uses varying separators: colon or multiple spaces
        # e.g. "Minimum password length:              0"
        #      "Force user logoff how long after time expires?:    Never"
        import re as _re
        m = _re.match(r"^(.+?)\s{2,}(.+)$", line)
        if not m:
            # try colon split
            if ":" in line:
                key, _, val = line.partition(":")
            else:
                continue
        else:
            key, val = m.group(1), m.group(2)
        key = key.strip().rstrip("?")
        val = val.strip()
        if not val:
            continue
        if "Minimum password length" in key:
            try:
                n = int(val)
                policy["min_length"] = n
                policy["min_length_ok"] = n >= 8
            except Exception:
                policy["min_length"] = val
        elif "Maximum password age" in key:
            policy["max_age_days"] = val
        elif "Minimum password age" in key:
            policy["min_age_days"] = val
        elif "Password history" in key:
            policy["history"] = val
        elif "Lockout threshold" in key:
            policy["lockout_threshold"] = val
        elif "Lockout duration" in key:
            policy["lockout_duration"] = val
        elif "Lockout observation" in key:
            policy["lockout_window"] = val
    return policy


def _get_login_events_from_supabase(limit: int = 100) -> list:
    """Pull stored login events from Supabase agent_actions for login_monitor."""
    try:
        rows = (supabase.table("agent_actions")
                .select("*")
                .eq("agent_name", "login_monitor")
                .order("ts", desc=True)
                .limit(limit)
                .execute().data or [])
        return rows
    except Exception:
        return []


def _store_login_event(event: dict) -> None:
    """Persist a login event to Supabase agent_actions table."""
    try:
        params = {
            "data_source":    "real_capture",
            "event_id":       event.get("event_id"),
            "event_name":     event.get("event_name", ""),
            "username":       event.get("username", ""),
            "domain":         event.get("domain", ""),
            "computer":       event.get("computer", MY_HOSTNAME),
            "logon_type":     event.get("logon_type", ""),
            "source_ip":      event.get("source_ip", ""),
            "severity":       event.get("severity", "low"),
            "confidence":     event.get("confidence", 0.5),
            "is_known_user":  event.get("is_known_user", True),
            "is_brute_force": event.get("is_brute_force", False),
            "failed_count":   event.get("failed_count", 0),
            "after_hours":    event.get("after_hours", False),
            "is_rdp":         event.get("is_rdp", False),
            "failure_reason": event.get("failure_reason", ""),
            "auth_package":   event.get("auth_package", ""),
            "display_target": event.get("username", ""),
            "event_timestamp": event.get("timestamp", ""),
        }
        supabase.table("agent_actions").insert({
            "agent_name":  "login_monitor",
            "action":      _action_from_event(event),
            "incident_id": None,
            "params":      params,
        }).execute()
    except Exception as exc:
        print(f"[LoginMonitor] Supabase store error: {exc}")


def _action_from_event(event: dict) -> str:
    etype = event.get("type", "")
    sev   = event.get("severity", "low")
    if etype == "login_failed":
        return "lock_account" if event.get("is_brute_force") else "alert_admin"
    if etype == "account_locked":
        return "alert_admin"
    if etype in ("user_created", "user_deleted", "password_reset"):
        return "alert_admin"
    if etype == "admin_logon":
        return "alert_admin" if sev in ("medium", "high") else "escalate"
    if etype == "login_success":
        return "monitor" if sev == "low" else "alert_admin"
    if etype == "logoff":
        return "monitor"
    if etype == "password_change":
        return "monitor"
    return "monitor"


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/live")
def login_live():
    """
    Full live login snapshot for THIS machine.
    Combines: active sessions (psutil), recent Security log events,
    local accounts, password policy, and risk summary.
    """
    try:
        from app.login.monitor import get_login_snapshot
        profile  = get_profile()
        known    = {u.lower() for u in profile.get("local_users", [])}

        sessions = _active_sessions()
        events, access_error = get_login_snapshot(known)
        accounts = _local_accounts()
        policy   = _password_policy()

        # Persist new events to Supabase (background — don't block response)
        import threading
        def _persist():
            for ev in events:
                _store_login_event(ev)
        threading.Thread(target=_persist, daemon=True).start()

        # Build failed summary from events
        failed_summary: dict = {}
        for ev in events:
            if ev.get("type") == "login_failed" and ev.get("username"):
                u = ev["username"]
                failed_summary[u] = failed_summary.get(u, 0) + 1

        # Build recent_logins list (last 30, all types)
        recent_logins = sorted(events, key=lambda e: e.get("timestamp", ""), reverse=True)[:30]

        risk_summary = {
            "critical": sum(1 for s in sessions if s["risk"] == "critical"),
            "medium":   sum(1 for s in sessions if s["risk"] == "medium"),
            "low":      sum(1 for s in sessions if s["risk"] == "low"),
            "failed_logins_total": sum(failed_summary.values()),
            "account_lockouts":    sum(1 for e in events if e.get("type") == "account_locked"),
            "admin_logons":        sum(1 for e in events if e.get("type") == "admin_logon"),
            "new_accounts":        sum(1 for e in events if e.get("type") == "user_created"),
            "password_changes":    sum(1 for e in events if e.get("type") in ("password_change", "password_reset")),
        }

        overall = (
            "critical" if risk_summary["critical"] > 0 or
                          any(e.get("severity") == "critical" for e in events) else
            "high"     if risk_summary["failed_logins_total"] >= 5 or
                          risk_summary["account_lockouts"] > 0 else
            "medium"   if risk_summary["medium"] > 0 else
            "low"
        )

        return {
            "timestamp":       datetime.now(timezone.utc).isoformat(),
            "overall_risk":    overall,
            "machine": {
                "hostname":    profile.get("hostname", MY_HOSTNAME),
                "primary_ip":  profile.get("primary_ip", MY_IP),
                "known_users": profile.get("local_users", []),
            },
            "active_sessions":  sessions,
            "recent_logins":    recent_logins,
            "failed_summary":   failed_summary,
            "local_accounts":   accounts,
            "password_policy":  policy,
            "risk_summary":     risk_summary,
            "access_error":     access_error,
        }

    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.get("/events")
def login_events(limit: int = Query(default=50, le=200)):
    """
    GET /login/events — last N structured login events from Security log.
    Returns all 10 event types with full field detail.
    """
    try:
        from app.login.monitor import get_login_snapshot
        profile = get_profile()
        known   = {u.lower() for u in profile.get("local_users", [])}
        events, access_error = get_login_snapshot(known)
        return {
            "timestamp":    datetime.now(timezone.utc).isoformat(),
            "count":        len(events),
            "events":       events[:limit],
            "access_error": access_error,
        }
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.get("/stats")
def login_stats():
    """
    GET /login/stats — aggregated login statistics from Supabase.
    """
    try:
        rows = _get_login_events_from_supabase(limit=500)
        by_type: dict = {}
        by_severity: dict = {}
        by_user: dict = {}
        for row in rows:
            p = row.get("params") or {}
            ename = p.get("event_name", "unknown")
            sev   = p.get("severity", "low")
            user  = p.get("username", "unknown")
            by_type[ename]     = by_type.get(ename, 0) + 1
            by_severity[sev]   = by_severity.get(sev, 0) + 1
            by_user[user]      = by_user.get(user, 0) + 1

        return {
            "timestamp":   datetime.now(timezone.utc).isoformat(),
            "total":       len(rows),
            "by_type":     by_type,
            "by_severity": by_severity,
            "top_users":   sorted(by_user.items(), key=lambda x: x[1], reverse=True)[:10],
        }
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
