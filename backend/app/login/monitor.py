"""
ATLAS Login Monitor — Windows Security Event Log collector.
Uses win32evtlog (pywin32) as primary reader — no admin required.

Monitors Event IDs:
  4624  Successful logon
  4625  Failed logon
  4634  Logoff
  4647  User-initiated logoff
  4720  User account created
  4726  User account deleted
  4723  Password change attempt
  4724  Password reset
  4740  Account locked out
  4672  Special privileges assigned (admin logon)
"""

import socket
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

WIN_HOSTNAME = socket.gethostname()

# ── state ──────────────────────────────────────────────────────────────────────
_seen_record_ids: set = set()
_failed_counts: dict = defaultdict(list)   # user -> [epoch timestamps]
_user_workstations: dict = defaultdict(set)
_lock = threading.Lock()

LOGON_TYPES = {
    2: "Interactive", 3: "Network", 4: "Batch",
    5: "Service", 7: "Unlock", 8: "NetworkCleartext",
    9: "NewCredentials", 10: "RemoteInteractive",
    11: "CachedInteractive", 12: "CachedRemoteInteractive",
    13: "CachedUnlock",
}

SYSTEM_ACCOUNTS = {
    "-", "", "system", "local service", "network service",
    "anonymous logon", "window manager", "dwm-1", "dwm-2",
    "umfd-0", "umfd-1",
}

TARGET_EIDS = {4624, 4625, 4634, 4647, 4720, 4726, 4723, 4724, 4740, 4672}


def _ts_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── win32evtlog reader ─────────────────────────────────────────────────────────

_access_error: str = ""  # set if Security log is inaccessible
_last_logged_error: str = ""  # suppress repeated log spam


def _read_win32evtlog(count: int = 100) -> list:
    """
    Read Security event log using win32evtlog (pywin32).
    Requires the process to run as Administrator (elevated).
    """
    global _access_error
    try:
        import win32evtlog
        import pywintypes

        handle = win32evtlog.OpenEventLog(None, "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        blocks = []
        read_count = 0

        while read_count < count:
            try:
                events = win32evtlog.ReadEventLog(handle, flags, 0)
            except pywintypes.error:
                break
            if not events:
                break
            for ev in events:
                if read_count >= count:
                    break
                eid = ev.EventID & 0xFFFF
                if eid not in TARGET_EIDS:
                    continue

                record_id = str(ev.RecordNumber)
                event_time = ev.TimeGenerated.Format("%Y-%m-%dT%H:%M:%S+00:00")

                # Parse insertion strings into named fields
                strings = list(ev.StringInserts or [])
                block = {
                    "event_id": eid,
                    "record_id": record_id,
                    "event_time": event_time,
                    "_strings": strings,
                }
                _parse_event_strings(block, eid, strings)
                blocks.append(block)
                read_count += 1

        win32evtlog.CloseEventLog(handle)
        _access_error = ""
        return blocks

    except ImportError:
        _access_error = "pywin32 not installed"
        return []
    except Exception as exc:
        global _last_logged_error
        msg = str(exc)
        if "1314" in msg or "privilege" in msg.lower() or "unauthorized" in msg.lower():
            _access_error = "Run backend as Administrator to read Security event log"
        else:
            _access_error = msg
        if _access_error != _last_logged_error:
            print(f"[LoginMonitor] {_access_error}")
            _last_logged_error = _access_error
        return []


# Event string field positions per Event ID
# https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/
_EID_FIELDS: dict = {
    # 4624: SubjectUserSid[0], SubjectUserName[1], SubjectDomainName[2], SubjectLogonId[3],
    #        TargetUserSid[4], TargetUserName[5], TargetDomainName[6], TargetLogonId[7],
    #        LogonType[8], ... IpAddress[18], IpPort[19], WorkstationName[11]
    4624: {"target_user": 5, "target_domain": 6, "logon_type": 8,
           "workstation": 11, "ip_address": 18},
    # 4625: SubjectUserName[1], TargetUserName[5], TargetDomainName[6],
    #        LogonType[10], WorkstationName[13], IpAddress[19], FailureReason[8]
    4625: {"target_user": 5, "target_domain": 6, "logon_type": 10,
           "workstation": 13, "ip_address": 19, "failure_reason": 8},
    # 4634: TargetUserName[1], TargetDomainName[2], LogonType[4]
    4634: {"target_user": 1, "target_domain": 2, "logon_type": 4},
    # 4647: TargetUserName[1]
    4647: {"target_user": 1, "target_domain": 2},
    # 4672: SubjectUserName[1]
    4672: {"target_user": 1, "target_domain": 2},
    # 4720: TargetUserName[0], SubjectUserName[4]
    4720: {"target_user": 0, "target_domain": 1},
    # 4726: TargetUserName[0]
    4726: {"target_user": 0, "target_domain": 1},
    # 4723: TargetUserName[0]
    4723: {"target_user": 0, "target_domain": 1},
    # 4724: TargetUserName[0]
    4724: {"target_user": 0, "target_domain": 1},
    # 4740: TargetUserName[0], TargetDomainName[1]
    4740: {"target_user": 0, "target_domain": 1},
}


def _safe_get(strings: list, idx: int) -> str:
    try:
        v = strings[idx] or ""
        return v.strip()
    except IndexError:
        return ""


def _parse_event_strings(block: dict, eid: int, strings: list) -> None:
    fields = _EID_FIELDS.get(eid, {})

    username = _safe_get(strings, fields.get("target_user", -1))
    domain   = _safe_get(strings, fields.get("target_domain", -1))
    lt_raw   = _safe_get(strings, fields.get("logon_type", -1))
    ip       = _safe_get(strings, fields.get("ip_address", -1))
    ws       = _safe_get(strings, fields.get("workstation", -1))
    fail_r   = _safe_get(strings, fields.get("failure_reason", -1))

    try:
        lt_int = int(lt_raw)
        block["logon_type"] = LOGON_TYPES.get(lt_int, lt_raw)
        block["logon_type_raw"] = lt_raw
    except (ValueError, TypeError):
        block["logon_type"] = lt_raw

    if ip and ip not in ("-", "::1", "127.0.0.1", ""):
        block["source_ip"] = ip
    if ws and ws not in ("-", ""):
        block["workstation"] = ws
    if fail_r:
        block["failure_reason"] = fail_r

    block["_names"]   = [username] if username else []
    block["_domains"] = [domain]   if domain   else []


# ── helpers ────────────────────────────────────────────────────────────────────

def _pick_user(block: dict) -> str:
    names = [n for n in block.get("_names", []) if n.lower() not in SYSTEM_ACCOUNTS]
    if not names:
        return ""
    return names[0]


def _pick_domain(block: dict) -> str:
    domains = [d for d in block.get("_domains", []) if d.lower() not in SYSTEM_ACCOUNTS and d != "-"]
    return domains[0] if domains else ""


def _after_hours() -> bool:
    return not (8 <= datetime.now().hour < 20)


def _check_brute(username: str) -> tuple:
    now = time.time()
    with _lock:
        times = [t for t in _failed_counts[username] if now - t <= 120]
        times.append(now)
        _failed_counts[username] = times
        count = len(times)
    return count >= 5, count


def _check_multi_ws(username: str, workstation: str) -> bool:
    if not workstation:
        return False
    with _lock:
        _user_workstations[username].add(workstation)
        return len(_user_workstations[username]) >= 2


def _mark_seen(record_id: str) -> bool:
    """Returns True if already seen (duplicate). Marks as seen."""
    with _lock:
        if record_id in _seen_record_ids:
            return True
        _seen_record_ids.add(record_id)
        if len(_seen_record_ids) > 5000:
            _seen_record_ids.clear()
        return False


def classify_block(block: dict, known_users: set, *, mark_seen: bool = True) -> dict | None:
    eid = block.get("event_id")
    if eid not in TARGET_EIDS:
        return None

    record_id = block.get("record_id", "")
    if not record_id:
        return None
    if mark_seen and _mark_seen(record_id):
        return None

    username    = _pick_user(block)
    domain      = _pick_domain(block)
    logon_type  = block.get("logon_type", "")
    source_ip   = block.get("source_ip", "")
    workstation = block.get("workstation", WIN_HOSTNAME)
    event_time  = block.get("event_time", _ts_now())
    auth_pkg    = block.get("auth_package", "")
    fail_reason = block.get("failure_reason", "")
    uname_lower = username.lower()
    is_known    = (uname_lower in known_users) if known_users else True
    after_hrs   = _after_hours()

    base = {
        "agent":      "Login Monitor",
        "username":   username,
        "domain":     domain,
        "computer":   workstation or WIN_HOSTNAME,
        "logon_type": logon_type,
        "source_ip":  source_ip,
        "timestamp":  event_time,
        "collector":  "login_monitor_win32evtlog",
        "hostname":   WIN_HOSTNAME,
        "source":     "real_capture",
        "event_id":   eid,
    }

    # ── 4625 Failed logon ──────────────────────────────────────────────────────
    if eid == 4625:
        if not username:
            return None
        is_brute, count = _check_brute(uname_lower)
        severity = (
            "critical" if count >= 10 else
            "high"     if is_brute else
            "medium"   if count >= 3 else
            "low"
        )
        return {**base,
            "type":           "login_failed",
            "event_name":     "failed_login",
            "auth_package":   auth_pkg,
            "failure_reason": fail_reason,
            "failed_count":   count,
            "is_brute_force": is_brute,
            "severity":       severity,
            "confidence":     round(min(0.60 + count * 0.04, 0.99), 2),
        }

    # ── 4624 Successful logon ──────────────────────────────────────────────────
    if eid == 4624:
        if not username:
            return None
        if logon_type in ("Service", "Batch") and is_known:
            return None
        multi_ws = _check_multi_ws(uname_lower, workstation)
        is_rdp   = logon_type == "RemoteInteractive"
        severity = (
            "high"   if not is_known else
            "medium" if after_hrs else
            "medium" if multi_ws else
            "low"
        )
        return {**base,
            "type":              "login_success",
            "event_name":        "successful_login",
            "auth_package":      auth_pkg,
            "is_known_user":     is_known,
            "is_rdp":            is_rdp,
            "after_hours":       after_hrs,
            "multi_workstation": multi_ws,
            "severity":          severity,
            "confidence":        0.95 if not is_known else (0.75 if after_hrs else 0.60),
        }

    # ── 4634 / 4647 Logoff ────────────────────────────────────────────────────
    if eid in (4634, 4647):
        if not username:
            return None
        return {**base,
            "type":       "logoff",
            "event_name": "user_logoff",
            "severity":   "low",
            "confidence": 0.99,
        }

    # ── 4720 User account created ─────────────────────────────────────────────
    if eid == 4720:
        if not username:
            return None
        return {**base,
            "type":       "user_created",
            "event_name": "account_created",
            "severity":   "high",
            "confidence": 0.97,
        }

    # ── 4726 User account deleted ─────────────────────────────────────────────
    if eid == 4726:
        if not username:
            return None
        return {**base,
            "type":       "user_deleted",
            "event_name": "account_deleted",
            "severity":   "high",
            "confidence": 0.97,
        }

    # ── 4723 Password change attempt ──────────────────────────────────────────
    if eid == 4723:
        if not username:
            return None
        return {**base,
            "type":       "password_change",
            "event_name": "password_change_attempt",
            "severity":   "medium",
            "confidence": 0.90,
        }

    # ── 4724 Password reset ───────────────────────────────────────────────────
    if eid == 4724:
        if not username:
            return None
        return {**base,
            "type":       "password_reset",
            "event_name": "password_reset",
            "severity":   "high",
            "confidence": 0.95,
        }

    # ── 4740 Account locked out ───────────────────────────────────────────────
    if eid == 4740:
        if not username:
            return None
        return {**base,
            "type":       "account_locked",
            "event_name": "account_lockout",
            "severity":   "high",
            "confidence": 0.99,
        }

    # ── 4672 Special privileges / admin logon ─────────────────────────────────
    if eid == 4672:
        if not username or uname_lower in ("system", "local service", "network service"):
            return None
        return {**base,
            "type":          "admin_logon",
            "event_name":    "special_privileges_assigned",
            "is_known_user": is_known,
            "severity":      "critical" if not is_known else "medium",
            "confidence":    0.92,
        }

    return None


# ── Background polling thread ──────────────────────────────────────────────────

def poll_login_events(known_users: set, push_fn) -> None:
    """
    Poll Windows Security log every 5 seconds via win32evtlog.
    Calls push_fn(event) for every new structured login event.
    Runs as a daemon thread — never returns.
    """
    while True:
        try:
            blocks = _read_win32evtlog(count=50)
            for block in blocks:
                ev = classify_block(block, known_users, mark_seen=True)
                if ev:
                    push_fn(ev)
        except Exception as exc:
            print(f"[LoginMonitor] poll error: {exc}")
        time.sleep(5)


# ── Brute-force window query ───────────────────────────────────────────────────

def get_brute_force_state() -> dict:
    now = time.time()
    with _lock:
        return {
            user: len([t for t in times if now - t <= 120])
            for user, times in _failed_counts.items()
            if len([t for t in times if now - t <= 120]) > 0
        }


# ── Snapshot for /login/live ───────────────────────────────────────────────────

def get_login_snapshot(known_users: set) -> tuple:
    """
    Returns (events, access_error) for the /login/live endpoint.
    Uses a local dedup set — never touches global _seen_record_ids.
    """
    blocks = _read_win32evtlog(count=100)

    local_seen: set = set()
    events: list = []
    for block in blocks:
        rid = block.get("record_id", "")
        if rid in local_seen:
            continue
        local_seen.add(rid)
        # mark_seen=False so we don't pollute the background thread's dedup
        ev = classify_block(block, known_users, mark_seen=False)
        if ev:
            events.append(ev)

    return events, _access_error
