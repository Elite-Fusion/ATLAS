"""
ATLAS Single Agent — Cybersecurity Threat Detection & Response
One agent handles the complete pipeline:
  capture → ML scoring → triage → analysis → decision → action → voice response
"""

import os
import json
import re
import socket
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

# ── LLM Client ────────────────────────────────────────────────────────────────
_client = OpenAI(
    base_url="https://integrate.api.nvidia.com/v1",
    api_key=os.environ["NVIDIA_API_KEY_SUPER"],
    timeout=30.0,
    max_retries=1,
)

NANO_MODEL  = "meta/llama-3.1-8b-instruct"
SUPER_MODEL = "nvidia/llama-3.3-nemotron-super-49b-v1"

HOSTNAME = socket.gethostname()

# ── Guardrails ────────────────────────────────────────────────────────────────
PROTECTED_IPS = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}
PROTECTED_IP_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                          "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                          "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                          "172.29.", "172.30.", "172.31.")
PROTECTED_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "LocalSystem", "NT AUTHORITY"}
PROTECTED_PROCESSES = {"explorer.exe", "winlogon.exe", "lsass.exe", "services.exe", "csrss.exe"}
HIGH_RISK_ACTIONS = {"block_ip", "lock_account", "isolate_machine", "quarantine_file", "disable_session", "force_reset"}

SYSTEM_PROMPT = f"""You are ATLAS — an AI-powered Security Operations Center (SOC) agent protecting {HOSTNAME}.

You handle the COMPLETE security pipeline in a single pass:
1. TRIAGE: Classify the event type and severity
2. ANALYSIS: Detect threats, map to MITRE ATT&CK, assess risk
3. DECISION: Compute risk score (0-100), select response actions
4. RESPONSE: Write operator summary and JARVIS-style spoken response

Risk score guide:
- severity: critical=40, high=25, medium=15, low=5
- confidence bonus: multiply by confidence (0.0-1.0)
- Cap at 100

Severity thresholds:
- score < 25  → LOW    → monitor
- score 25-49 → MEDIUM → alert_admin
- score 50-74 → HIGH   → block_ip / lock_account
- score 75+   → CRITICAL → isolate_machine (requires admin approval)

GUARDRAILS — NEVER act against:
- Private IPs: 127.0.0.1, ::1, 10.x, 192.168.x, 172.16-31.x
- Protected accounts: SYSTEM, LOCAL SERVICE, NETWORK SERVICE
- Critical processes: explorer.exe, winlogon.exe, lsass.exe, services.exe, csrss.exe
- Only recommend destructive actions if confidence > 0.80

High-risk actions requiring admin approval: block_ip, lock_account, isolate_machine, quarantine_file, disable_session, force_reset

Respond ONLY with valid JSON:
{{
  "event_type": "",
  "severity": "low|medium|high|critical",
  "risk_score": 0,
  "confidence": 0.0,
  "mitre_tactic": "",
  "mitre_technique": "",
  "root_cause": "",
  "business_impact": "",
  "recommended_actions": [],
  "approved_actions": [],
  "pending_approval": [],
  "requires_admin_approval": false,
  "reasoning": "",
  "operator_summary": "",
  "spoken_response": ""
}}"""


def _call_llm(prompt: str, use_deep: bool = False) -> str:
    model = SUPER_MODEL if use_deep else NANO_MODEL
    resp = _client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.1,
        max_tokens=2048,
    )
    return resp.choices[0].message.content


def _parse(raw: str) -> dict:
    cleaned = re.sub(r"```(?:json)?|```", "", raw).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass
    return {"error": "parse_failed", "raw": raw[:300]}


def _is_protected_ip(ip: str) -> bool:
    if not ip:
        return True
    return ip in PROTECTED_IPS or ip.startswith(PROTECTED_IP_PREFIXES)


def _guardrail_filter(actions: list, event: dict) -> tuple[list, list]:
    safe, blocked = [], []
    src_ip = event.get("source_ip", "")
    target_user = event.get("target_user", "") or event.get("user", "")
    process = event.get("process", "")

    for action in actions:
        if action == "block_ip" and _is_protected_ip(src_ip):
            blocked.append(f"block_ip blocked: {src_ip} is protected")
            continue
        if action in ("lock_account", "disable_session", "force_reset"):
            if target_user.upper() in {a.upper() for a in PROTECTED_ACCOUNTS}:
                blocked.append(f"{action} blocked: {target_user} is protected")
                continue
        if action == "kill_process":
            if process.lower() in {p.lower() for p in PROTECTED_PROCESSES}:
                blocked.append(f"kill_process blocked: {process} is critical")
                continue
        safe.append(action)
    return safe, blocked


def run_atlas_single_agent(event: dict) -> dict:
    """
    Single agent handles the complete ATLAS pipeline.
    Input:  raw security event dict
    Output: full analysis + response dict
    """
    severity = event.get("severity", "medium")
    use_deep = severity in ("high", "critical")

    prompt = (
        f"Security event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}\n\n"
        f"Perform complete triage, analysis, decision, and response for this event."
    )

    raw = _call_llm(prompt, use_deep=use_deep)
    result = _parse(raw)

    if "error" in result:
        return {
            "event_type": event.get("type", "unknown"),
            "severity": "low",
            "risk_score": 0,
            "reasoning": "Parse failed — defaulting to monitor",
            "approved_actions": ["monitor"],
            "pending_approval": [],
            "requires_admin_approval": False,
            "operator_summary": "Event logged. Manual review recommended.",
            "spoken_response": f"ATLAS detected an event on {HOSTNAME}. Monitoring in progress.",
        }

    # Apply guardrails to LLM-recommended actions
    all_actions = list(dict.fromkeys(
        result.get("approved_actions", []) +
        result.get("pending_approval", []) +
        result.get("recommended_actions", [])
    ))
    safe_actions, guardrail_blocks = _guardrail_filter(all_actions, event)

    approved = [a for a in safe_actions if a not in HIGH_RISK_ACTIONS]
    pending  = [a for a in safe_actions if a in HIGH_RISK_ACTIONS]

    if guardrail_blocks:
        result["reasoning"] = result.get("reasoning", "") + f" [GUARDRAILS BLOCKED: {'; '.join(guardrail_blocks)}]"

    result["approved_actions"]      = approved
    result["pending_approval"]      = pending
    result["requires_admin_approval"] = len(pending) > 0
    result["hostname"]              = HOSTNAME

    return result


# ── Demo ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    sample_event = {
        "type": "brute_force",
        "severity": "high",
        "source_ip": "203.0.113.45",
        "target_user": "admin",
        "failed_logins": 25,
        "timestamp": "2025-01-01T03:15:00Z",
        "source": "real_capture",
        "is_anomaly": True,
    }

    print(f"[ATLAS Single Agent] Processing event on {HOSTNAME}...")
    result = run_atlas_single_agent(sample_event)

    print("\n=== ATLAS SINGLE AGENT RESULT ===")
    print(f"Event Type    : {result.get('event_type')}")
    print(f"Severity      : {result.get('severity')}")
    print(f"Risk Score    : {result.get('risk_score')}/100")
    print(f"Confidence    : {result.get('confidence')}")
    print(f"MITRE Tactic  : {result.get('mitre_tactic')}")
    print(f"Root Cause    : {result.get('root_cause')}")
    print(f"Approved Acts : {result.get('approved_actions')}")
    print(f"Needs Approval: {result.get('pending_approval')}")
    print(f"Reasoning     : {result.get('reasoning')}")
    print(f"Summary       : {result.get('operator_summary')}")
    print(f"ATLAS Says    : {result.get('spoken_response')}")
