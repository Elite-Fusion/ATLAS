"""
ATLAS Multi-Agent Orchestrator
Coordinates all specialist agents in parallel using LangGraph:
  TriageAgent → [FirewallAgent || ThreatIntelAgent || NetworkMonitorAgent ||
                 MalwareDetectionAgent || LoginMonitorAgent || ForensicsAgent]
              → DecisionMakingAgent → VoiceResponseAgent
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

import triage_agent
import firewall_agent
import threat_intel_agent
import network_monitor_agent
import malware_detection_agent
import login_monitor_agent
import forensics_agent
import decision_making_agent
import voice_response_agent

HOSTNAME = socket.gethostname()

# Maps each agent name to its module
AGENT_REGISTRY = {
    "firewall":          firewall_agent,
    "threat_intel":      threat_intel_agent,
    "network_monitor":   network_monitor_agent,
    "malware_detection": malware_detection_agent,
    "login_monitor":     login_monitor_agent,
    "forensics":         forensics_agent,
    # Fallback agents (same modules, different routing)
    "log_analysis":      threat_intel_agent,
    "incident_response": forensics_agent,
    "phishing_detection": threat_intel_agent,
    "insider_threat":    login_monitor_agent,
    "password_security": login_monitor_agent,
}

HIGH_RISK_ACTIONS = {
    "block_ip", "lock_account", "isolate_machine",
    "quarantine_file", "disable_session", "force_reset",
}

PROTECTED_IPS = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}
PROTECTED_IP_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                          "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                          "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                          "172.29.", "172.30.", "172.31.")
PROTECTED_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "LocalSystem", "NT AUTHORITY"}
PROTECTED_PROCESSES = {"explorer.exe", "winlogon.exe", "lsass.exe", "services.exe", "csrss.exe"}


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


def _run_agent(agent_name: str, event: dict) -> tuple[str, dict]:
    module = AGENT_REGISTRY.get(agent_name)
    if not module:
        return agent_name, {"action": "skipped", "reasoning": "Agent not found", "severity": "low"}
    try:
        return agent_name, module.run(event)
    except Exception as e:
        return agent_name, {"action": "error", "reasoning": str(e), "severity": "low"}


def run_atlas_multi_agent(event: dict) -> dict:
    """
    Full multi-agent pipeline.
    Input:  raw security event dict
    Output: full analysis + response dict with per-agent findings
    """
    print(f"\n[ATLAS] ── Step 1: Triage ──────────────────────────────────")
    triage = triage_agent.run(event)
    selected = triage.get("selected_agents", ["log_analysis", "threat_intel"])
    print(f"[ATLAS] Event: {triage['event_type']} | Severity: {triage['severity']}")
    print(f"[ATLAS] Selected agents: {selected}")

    print(f"\n[ATLAS] ── Step 2: Parallel Agent Execution ────────────────")
    agent_results = {}
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(_run_agent, name, event): name
            for name in selected
        }
        for future in as_completed(futures):
            agent_name, result = future.result()
            agent_results[agent_name] = result
            print(f"[ATLAS]   {agent_name}: {result.get('action')} | {result.get('severity')}")

    print(f"\n[ATLAS] ── Step 3: Decision Making ─────────────────────────")
    decision = decision_making_agent.run(event, agent_results)

    # Apply guardrails
    all_actions = list(dict.fromkeys(
        decision.get("approved_actions", []) +
        decision.get("pending_approval", []) +
        decision.get("recommended_actions", [])
    ))
    safe_actions, guardrail_blocks = _guardrail_filter(all_actions, event)
    approved = [a for a in safe_actions if a not in HIGH_RISK_ACTIONS]
    pending  = [a for a in safe_actions if a in HIGH_RISK_ACTIONS]

    if guardrail_blocks:
        decision["reasoning"] = decision.get("reasoning", "") + f" [GUARDRAILS BLOCKED: {'; '.join(guardrail_blocks)}]"

    decision["approved_actions"]       = approved
    decision["pending_approval"]       = pending
    decision["requires_admin_approval"] = len(pending) > 0

    print(f"[ATLAS] Risk Score: {decision.get('risk_score')}/100 | Severity: {decision.get('severity')}")
    print(f"[ATLAS] Approved: {approved} | Pending Approval: {pending}")

    print(f"\n[ATLAS] ── Step 4: Voice Response ──────────────────────────")
    voice = voice_response_agent.run(event, decision)
    print(f"[ATLAS] ATLAS says: {voice.get('spoken_response')}")

    return {
        "hostname":              HOSTNAME,
        "triage":                triage,
        "agent_results":         agent_results,
        "decision":              decision,
        "voice":                 voice,
        "final_response":        decision.get("reasoning", ""),
        "spoken_response":       voice.get("spoken_response", ""),
        "approved_actions":      approved,
        "pending_approval":      pending,
        "requires_admin_approval": len(pending) > 0,
        "risk_score":            decision.get("risk_score", 0),
        "severity":              decision.get("severity", "medium"),
    }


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

    print(f"[ATLAS Multi-Agent] Processing event on {HOSTNAME}...")
    result = run_atlas_multi_agent(sample_event)

    print("\n=== ATLAS MULTI-AGENT RESULT ===")
    print(f"Severity      : {result['severity']}")
    print(f"Risk Score    : {result['risk_score']}/100")
    print(f"Agents Used   : {list(result['agent_results'].keys())}")
    print(f"Approved Acts : {result['approved_actions']}")
    print(f"Needs Approval: {result['pending_approval']}")
    print(f"ATLAS Says    : {result['spoken_response']}")
