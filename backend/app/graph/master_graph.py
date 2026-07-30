"""
ATLAS Master Graph — LangGraph orchestration
Triage → Parallel Agent Execution → Decision → Respond
All agents run concurrently. Memory augments every decision.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from langgraph.graph import StateGraph, END
from app.graph.state import AtlasState
from app.llm.clients import deep_reasoning, voice_synthesis
from app.agents.login_monitor_agent import LoginMonitorAgent
from app.agents.firewall_agent import FirewallAgent
from app.agents.incident_response_agent import IncidentResponseAgent
from app.agents.log_analysis_agent import LogAnalysisAgent
from app.agents.threat_intel_agent import ThreatIntelAgent
from app.agents.network_monitor_agent import NetworkMonitorAgent
from app.agents.malware_detection_agent import MalwareDetectionAgent
from app.agents.phishing_detection_agent import PhishingDetectionAgent
from app.agents.forensics_agent import ForensicsAgent
from app.agents.password_security_agent import PasswordSecurityAgent
from app.agents.insider_threat_agent import InsiderThreatAgent
from app.agents.report_generation_agent import ReportGenerationAgent
from app.agents.voice_assistant_agent import VoiceAssistantAgent
from app.agents.decision_making_agent import DecisionMakingAgent
from app.db.writer import insert_event, insert_incident, insert_agent_action, insert_decision_log
from app.memory.atlas_memory import store_incident_memory, recall_similar, get_threat_pattern, get_ip_pattern
from app.network.machine_profile import get_agent_context_header
from app.actions.executor import execute_actions
import socket
import json
import re

MY_HOSTNAME = socket.gethostname()

AGENTS = {
    "login_monitor":      LoginMonitorAgent(),
    "firewall":           FirewallAgent(),
    "incident_response":  IncidentResponseAgent(),
    "log_analysis":       LogAnalysisAgent(),
    "threat_intel":       ThreatIntelAgent(),
    "network_monitor":    NetworkMonitorAgent(),
    "malware_detection":  MalwareDetectionAgent(),
    "phishing_detection": PhishingDetectionAgent(),
    "forensics":          ForensicsAgent(),
    "password_security":  PasswordSecurityAgent(),
    "insider_threat":     InsiderThreatAgent(),
    "report_generation":  ReportGenerationAgent(),
    "voice_assistant":    VoiceAssistantAgent(),
    "decision_making":    DecisionMakingAgent(),
}

HIGH_RISK_ACTIONS = {
    "block_ip", "lock_account", "isolate_machine",
    "quarantine_file", "disable_session", "force_reset",
}

EVENT_AGENT_MAP = {
    "brute_force":          ["login_monitor", "firewall", "threat_intel"],
    "port_scan":            ["network_monitor", "firewall", "threat_intel"],
    "ddos":                 ["network_monitor", "firewall", "log_analysis"],
    "sql_injection":        ["firewall", "log_analysis", "threat_intel"],
    "phishing":             ["phishing_detection", "threat_intel", "log_analysis"],
    "malware":              ["malware_detection", "forensics", "incident_response"],
    "xss":                  ["firewall", "log_analysis", "threat_intel"],
    "reverse_shell":        ["network_monitor", "malware_detection", "forensics"],
    "privilege_escalation": ["incident_response", "forensics", "log_analysis"],
    "insider_threat":       ["login_monitor", "insider_threat", "log_analysis"],
    "data_exfiltration":    ["network_monitor", "insider_threat", "forensics"],
    "weak_password":        ["password_security", "login_monitor"],
    "security_posture":     ["password_security", "firewall", "log_analysis"],
}


def triage_node(state: AtlasState) -> AtlasState:
    event = state["event"]
    try:
        insert_event(event)
    except Exception:
        pass

    etype = event.get("type", "normal")

    # Agent selection is LOCKED to EVENT_AGENT_MAP — never let LLM override this.
    # This prevents the LLM from routing e.g. a posture event to phishing_detection
    # which would then hallucinate fake source IPs and create false incidents.
    selected_agents = EVENT_AGENT_MAP.get(etype, ["log_analysis", "threat_intel"])

    # Memory context for severity escalation only
    past = recall_similar(event, limit=2)
    pattern = get_threat_pattern(etype)
    ip_pattern = get_ip_pattern(event.get("source_ip", ""))

    # Use scored severity from event — LLM can only escalate, never change type
    severity = event.get("severity", "medium")
    if pattern.get("is_recurring") and severity in ("low", "medium"):
        severity = "high"
    # Repeat offender IP — always escalate to high minimum
    if ip_pattern.get("is_repeat_offender") and severity in ("low", "medium"):
        severity = "high"

    state["triage_result"]  = {"severity": severity, "agents": selected_agents, "reasoning": "rule-based"}
    state["selected_agents"] = selected_agents[:6]
    state["memory_context"]  = past
    state["ip_pattern"]      = ip_pattern

    # Build incident title strictly from real event fields — never from LLM output
    subtype = event.get("subtype", "")
    process = event.get("process", "")
    user    = event.get("user") or event.get("target_user", "")
    src_ip  = event.get("source_ip", MY_HOSTNAME)

    # For local-machine events use hostname, not a random IP
    is_local = src_ip in (MY_HOSTNAME, "unknown") or src_ip.startswith("172.17.")

    if subtype:
        title = f"{subtype.replace('_', ' ').title()} on {MY_HOSTNAME}"
    elif user and user not in ("unknown", ""):
        title = f"{etype.replace('_', ' ').title()} — user: {user} on {MY_HOSTNAME}"
    elif process and process not in ("unknown", ""):
        title = f"{etype.replace('_', ' ').title()} — {process} on {MY_HOSTNAME}"
    elif is_local:
        title = f"{etype.replace('_', ' ').title()} on {MY_HOSTNAME}"
    else:
        title = f"{etype.replace('_', ' ').title()} from {src_ip}"

    try:
        incident = insert_incident(title=title, severity=severity)
        state["incident_id"] = incident.data[0]["id"] if incident.data else None
    except Exception:
        state["incident_id"] = None

    return state


def _run_agent(agent_name: str, event: dict, memory_context: list) -> tuple[str, dict]:
    agent = AGENTS.get(agent_name)
    if not agent:
        return agent_name, {"action": "skipped", "reasoning": "Agent not found", "severity": "low"}
    # Inject memory into event context for the agent
    ctx = dict(event)
    if memory_context:
        ctx["_memory"] = [
            {"event_type": m.get("event_type"), "past_action": m.get("agent_results_summary", {}).get(agent_name, {}).get("action")}
            for m in memory_context
        ]
    try:
        return agent_name, agent.run(ctx)
    except Exception as e:
        return agent_name, {"action": "error", "reasoning": str(e), "severity": "low"}


def agent_execution_node(state: AtlasState) -> AtlasState:
    """Run all selected agents in parallel using ThreadPoolExecutor."""
    results = {}
    memory_ctx = state.get("memory_context", [])

    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(_run_agent, name, state["event"], memory_ctx): name
            for name in state["selected_agents"]
        }
        for future in as_completed(futures):
            agent_name, result = future.result()
            results[agent_name] = result
            try:
                insert_agent_action(
                    incident_id=state["incident_id"],
                    agent_name=agent_name,
                    action=result.get("action", "unknown"),
                    params=result,
                )
            except Exception:
                pass

    state["agent_results"] = results
    state["requires_approval"] = any(r.get("action") in HIGH_RISK_ACTIONS for r in results.values())
    return state


# ── Guardrail constants ───────────────────────────────────────────────────────
_PROTECTED_IPS = {
    "127.0.0.1", "::1", "localhost", "0.0.0.0",
    "255.255.255.255",
}
_PROTECTED_IP_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                           "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                           "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                           "172.29.", "172.30.", "172.31.")
_PROTECTED_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "LocalSystem",
                        "NT AUTHORITY", ""}
_PROTECTED_PROCESSES = {"explorer.exe", "winlogon.exe", "lsass.exe",
                         "services.exe", "csrss.exe", "smss.exe", "wininit.exe"}


def _is_protected_ip(ip: str) -> bool:
    if not ip:
        return True
    ip = ip.strip()
    if ip in _PROTECTED_IPS:
        return True
    if ip.startswith(_PROTECTED_IP_PREFIXES):
        return True
    # Gateway check
    from app.network.machine_profile import get_profile
    gw = get_profile().get("network_topology", {}).get("gateway", "")
    if gw and ip == gw:
        return True
    return False


def _guardrail_filter(actions: list[str], event: dict, agent_results: dict) -> tuple[list[str], list[str]]:
    """
    Validate every action against guardrails.
    Returns (safe_actions, blocked_reasons).
    """
    safe, blocked = [], []
    src_ip = event.get("source_ip", "")
    target_user = event.get("target_user", "") or event.get("user", "")
    process = event.get("process", "")

    # Pull targets from agent results too
    for r in agent_results.values():
        if isinstance(r, dict):
            src_ip = src_ip or r.get("target_ip", "") or r.get("source_ip", "")
            target_user = target_user or r.get("target_user", "") or r.get("affected_user", "")
            process = process or r.get("process", "")

    for action in actions:
        if action in ("block_ip",) and _is_protected_ip(src_ip):
            blocked.append(f"{action} blocked: {src_ip} is a protected IP")
            continue
        if action in ("lock_account", "disable_session", "force_password_reset", "force_reset"):
            if target_user.upper() in {a.upper() for a in _PROTECTED_ACCOUNTS}:
                blocked.append(f"{action} blocked: {target_user} is a protected account")
                continue
        if action == "kill_process":
            if process.lower() in {p.lower() for p in _PROTECTED_PROCESSES}:
                blocked.append(f"kill_process blocked: {process} is a critical system process")
                continue
        safe.append(action)
    return safe, blocked


def _compute_risk_score(event: dict, agent_results: dict, memory_context: list,
                        ip_pattern: dict) -> tuple[int, list[str]]:
    """
    Deterministic risk score 0–100 computed from real evidence.
    Returns (score, score_breakdown_list).
    """
    breakdown = []

    # 1. Base severity score
    sev = event.get("severity", "low")
    sev_scores = {"critical": 40, "high": 25, "medium": 15, "low": 5}
    base = sev_scores.get(sev, 5)
    breakdown.append(f"severity={sev}(+{base})")

    # 2. Confidence — average across agent results
    confidences = [r.get("confidence", 0.7) for r in agent_results.values()
                   if isinstance(r, dict) and r.get("confidence")]
    avg_conf = sum(confidences) / len(confidences) if confidences else 0.7
    conf_bonus = round(base * avg_conf) - base  # bonus above base
    score = round(base * avg_conf)
    breakdown.append(f"confidence={avg_conf:.2f}(score={score})")

    # 3. Supporting agents bonus
    active_agents = [k for k, v in agent_results.items()
                     if isinstance(v, dict) and v.get("action") not in ("error", "skipped", "monitor")]
    agent_bonus = max(0, len(active_agents) - 1) * 5
    score += agent_bonus
    breakdown.append(f"active_agents={len(active_agents)}(+{agent_bonus})")

    # 4. Firewall disabled
    from app.network.machine_profile import get_profile
    if not get_profile().get("firewall", {}).get("enabled", True):
        score += 10
        breakdown.append("firewall_disabled(+10)")

    # 5. Memory recurrence
    if ip_pattern.get("is_repeat_offender"):
        score += 10
        breakdown.append(f"repeat_offender_ip(+10, seen {ip_pattern.get('times_seen', 0)}x)")
    elif len(memory_context) >= 3:
        score += 10
        breakdown.append(f"recurring_threat_type(+10, {len(memory_context)} past incidents)")

    # 6. ML anomaly score from event
    ml_score = event.get("ml_score", 0)
    if ml_score and ml_score > 0.7:
        score += 5
        breakdown.append(f"ml_anomaly(+5, score={ml_score:.2f})")

    # 7. High-severity agent findings pile-on
    critical_agents = [k for k, v in agent_results.items()
                       if isinstance(v, dict) and v.get("severity") in ("critical", "high")]
    if len(critical_agents) >= 2:
        score += 5
        breakdown.append(f"multi_agent_high_sev(+5, agents={critical_agents})")

    return min(score, 100), breakdown


def _severity_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _correlate_findings(agent_results: dict, event: dict) -> dict:
    """
    Group agent findings into a correlated incident summary.
    Returns a dict with incident_type, supporting_agents, shared_indicators.
    """
    supporting = []
    shared_ips, shared_users, shared_processes = set(), set(), set()
    threat_types = []

    src_ip = event.get("source_ip", "")
    event_type = event.get("type", "unknown")

    for agent_name, result in agent_results.items():
        if not isinstance(result, dict):
            continue
        if result.get("action") in ("error", "skipped"):
            continue
        supporting.append(agent_name)

        # Collect shared indicators
        for field in ("target_ip", "source_ip", "destination_ip"):
            val = result.get(field, "")
            if val and val not in ("unknown", ""):
                shared_ips.add(val)
        for field in ("target_user", "affected_user", "suspect_user"):
            val = result.get(field, "")
            if val and val not in ("unknown", ""):
                shared_users.add(val)
        proc = result.get("process", "")
        if proc and proc not in ("unknown", ""):
            shared_processes.add(proc)

        # Collect threat type labels
        threat = result.get("threat") or result.get("malware_type") or result.get("mitre_tactic", "")
        if threat:
            threat_types.append(str(threat))

    # Derive incident type from event type + agent findings
    incident_type = event_type.replace("_", " ").title()
    if threat_types:
        incident_type = f"{incident_type} — {', '.join(set(threat_types[:3]))}"

    return {
        "incident_type":    incident_type,
        "supporting_agents": supporting,
        "shared_ips":       list(shared_ips),
        "shared_users":     list(shared_users),
        "shared_processes": list(shared_processes),
    }


def _decision_system() -> str:
    return get_agent_context_header() + """
You are the AI SOC Decision Engine for ATLAS protecting the machine above.

You receive:
- The real event that triggered the pipeline
- Findings from all security agents that analysed it
- A pre-computed risk score and severity
- Correlated incident summary
- Memory context (past similar incidents)

Your job:
1. Synthesise all agent findings into ONE unified incident assessment
2. Identify the root cause from the evidence
3. Assess business impact on THIS specific machine (reference hostname, open ports, users)
4. Select response actions from: monitor, alert_admin, block_ip, kill_process, quarantine_file, isolate_machine, disable_session, lock_account, force_password_reset, rate_limit
5. Separate actions into approved_actions (safe, auto-execute) vs pending_approval (destructive, need human)
6. Write clear reasoning referencing ONLY the supplied evidence

GUARDRAILS — NEVER recommend actions against:
- Private IPs: 127.0.0.1, ::1, 10.x, 192.168.x, 172.16-31.x, gateway IP
- Protected accounts: SYSTEM, LOCAL SERVICE, NETWORK SERVICE
- Critical processes: explorer.exe, winlogon.exe, lsass.exe, services.exe, csrss.exe
- Only recommend destructive actions if confidence > 0.80 AND 2+ agents agree

High-risk actions requiring admin approval: block_ip, lock_account, isolate_machine, quarantine_file, disable_session, force_password_reset

Respond ONLY with valid JSON — no markdown, no text outside the JSON:
{
  "incident_type": "",
  "root_cause": "",
  "severity": "low|medium|high|critical",
  "risk_score": 0,
  "business_impact": "",
  "recommended_actions": [],
  "requires_admin_approval": true,
  "reasoning": "",
  "supporting_agents": [],
  "confidence": 0.0,
  "action": "execute|escalate|resolve",
  "approved_actions": [],
  "pending_approval": [],
  "overall_threat": "low|medium|high|critical",
  "recommendations": [""]
}"""


def decision_node(state: AtlasState) -> AtlasState:
    event         = state["event"]
    agent_results = state["agent_results"]
    memory_ctx    = state.get("memory_context", [])
    ip_pattern    = state.get("ip_pattern", {})

    # Step 1: Deterministic risk score — computed from real evidence, not LLM
    risk_score, score_breakdown = _compute_risk_score(event, agent_results, memory_ctx, ip_pattern)
    computed_severity = _severity_from_score(risk_score)

    # Step 2: Correlate findings across agents
    correlation = _correlate_findings(agent_results, event)

    # Step 3: Build the full payload for LLM reasoning
    payload = {
        "event":              event,
        "agent_results":      agent_results,
        "memory_context":     memory_ctx[:2],   # last 2 similar incidents
        "computed_risk_score": risk_score,
        "computed_severity":  computed_severity,
        "score_breakdown":    score_breakdown,
        "correlation":        correlation,
        "ip_pattern":         ip_pattern,
    }

    # Step 4: LLM deep reasoning — synthesise root cause, business impact, response
    raw = deep_reasoning(
        f"Correlated incident data:\n{json.dumps(payload, indent=2)}\n\n"
        f"The deterministic risk score is {risk_score}/100 ({computed_severity.upper()}). "
        f"Synthesise the root cause, business impact, and response. "
        f"Use the pre-computed risk_score and severity in your output.",
        system=_decision_system(),
    )
    cleaned = re.sub(r"```(?:json)?", "", raw).strip()
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    try:
        result = json.loads(match.group() if match else cleaned)
    except (json.JSONDecodeError, AttributeError):
        result = {}

    # Step 5: Guardrail validation — strip any unsafe actions the LLM recommended
    llm_approved  = result.get("approved_actions", [])
    llm_pending   = result.get("pending_approval", [])
    llm_recommended = result.get("recommended_actions", [])

    # Separate high-risk from safe actions
    all_actions = list(dict.fromkeys(llm_approved + llm_pending + llm_recommended))
    safe_actions, guardrail_blocks = _guardrail_filter(all_actions, event, agent_results)

    # Re-split into approved vs pending based on HIGH_RISK_ACTIONS
    approved_actions = [a for a in safe_actions if a not in HIGH_RISK_ACTIONS]
    pending_actions  = [a for a in safe_actions if a in HIGH_RISK_ACTIONS]

    # Confidence gate: only allow destructive actions if confidence > 0.80 AND 2+ agents
    llm_confidence = float(result.get("confidence", 0.7))
    n_supporting   = len(correlation["supporting_agents"])
    if llm_confidence < 0.80 or n_supporting < 2:
        # Demote pending destructive actions to recommendations only
        pending_actions = [a for a in pending_actions
                           if a not in ("isolate_machine", "quarantine_file")]

    # Step 6: Memory auto-execute for repeat offenders
    reasoning = result.get("reasoning", f"Risk score {risk_score}/100. {'; '.join(score_breakdown)}")
    if ip_pattern.get("is_repeat_offender") and pending_actions:
        times = ip_pattern["times_seen"]
        approved_actions = approved_actions + pending_actions
        pending_actions  = []
        reasoning += f" [AUTO-EXECUTE: repeat offender IP seen {times}x — skipping approval.]"

    if guardrail_blocks:
        reasoning += f" [GUARDRAILS BLOCKED: {'; '.join(guardrail_blocks)}]"

    # Step 7: Populate state
    state["approved_actions"]   = approved_actions
    state["pending_approval"]   = pending_actions
    state["overall_threat"]     = result.get("overall_threat", computed_severity)
    state["requires_approval"]  = len(pending_actions) > 0
    state["recommendations"]    = result.get("recommendations", [])
    state["decision_reasoning"] = reasoning

    # Step 8: Enrich state with full structured decision for storage
    state["decision_detail"] = {
        "incident_type":        result.get("incident_type", correlation["incident_type"]),
        "root_cause":           result.get("root_cause", ""),
        "severity":             result.get("severity", computed_severity),
        "risk_score":           result.get("risk_score", risk_score),
        "business_impact":      result.get("business_impact", ""),
        "recommended_actions":  result.get("recommended_actions", []),
        "requires_admin_approval": len(pending_actions) > 0,
        "reasoning":            reasoning,
        "supporting_agents":    result.get("supporting_agents", correlation["supporting_agents"]),
        "confidence":           llm_confidence,
        "score_breakdown":      score_breakdown,
        "guardrail_blocks":     guardrail_blocks,
        "correlation":          correlation,
    }

    # Step 9: Write agent_actions row for fleet grid visibility
    try:
        insert_agent_action(
            incident_id=state["incident_id"],
            agent_name="decision_making",
            action=result.get("action", "execute"),
            params={
                "severity":         result.get("severity", computed_severity),
                "risk_score":       risk_score,
                "confidence":       llm_confidence,
                "approved_actions": approved_actions,
                "pending_approval": pending_actions,
                "recommendations":  state["recommendations"],
                "reasoning":        reasoning[:300],
                "incident_type":    state["decision_detail"]["incident_type"],
                "root_cause":       state["decision_detail"]["root_cause"][:200],
                "source_ip":        event.get("source_ip", ""),
                "target_ip":        event.get("source_ip", ""),
                "display_target":   event.get("source_ip") or event.get("type", ""),
                "data_source":      "real_capture",
            },
        )
    except Exception:
        pass

    return state


def respond_node(state: AtlasState) -> AtlasState:
    event = state["event"]
    agent_results = state["agent_results"]
    decision_reasoning = state.get("decision_reasoning", "")
    pending = state.get("pending_approval", [])
    recommendations = state.get("recommendations", [])

    # Execute approved actions on the real machine
    approved = state.get("approved_actions", [])
    execution_outcomes = []
    if approved:
        execution_outcomes = execute_actions(approved, event, agent_results)
        executed_ok  = [o["action"] for o in execution_outcomes if o.get("success")]
        executed_fail = [o["action"] for o in execution_outcomes if not o.get("success")]
        if executed_ok:
            decision_reasoning += f" Executed: {', '.join(executed_ok)}."
        if executed_fail:
            decision_reasoning += f" Failed (needs admin): {', '.join(executed_fail)}."

    # Build rich final response
    parts = [decision_reasoning]
    if pending:
        parts.append(f"Awaiting administrator approval for: {', '.join(pending)}.")
    if recommendations:
        parts.append(f"Recommendations: {'; '.join(recommendations[:2])}.")
    final_response = " ".join(filter(None, parts)) or "Incident processed. No further action required."

    state["final_response"] = final_response

    # JARVIS-style spoken response via NVIDIA NIM
    voice_prompt = (
        f"Security event: {event.get('type', 'unknown')} from {event.get('source_ip', 'unknown')}. "
        f"Severity: {state.get('overall_threat', 'medium')}. "
        f"Summary: {decision_reasoning[:300]}"
    )
    if state.get("voice_query"):
        voice_prompt = f"Operator asked: '{state['voice_query']}'. {voice_prompt}"

    try:
        state["spoken_response"] = voice_synthesis(voice_prompt)
    except Exception:
        state["spoken_response"] = final_response

    # Persist decision + store in memory
    try:
        insert_decision_log(
            incident_id=state["incident_id"],
            reasoning_text=final_response,
            plan_json={
                "agent_results":    agent_results,
                "approved_actions": state["approved_actions"],
                "pending_approval": state["pending_approval"],
                "recommendations":  recommendations,
                "execution_outcomes": execution_outcomes,
                "decision_detail":  state.get("decision_detail", {}),
            },
        )
    except Exception:
        pass

    try:
        store_incident_memory(
            event=event,
            agent_results=agent_results,
            final_response=final_response,
            incident_id=state["incident_id"],
        )
    except Exception:
        pass

    return state


def build_graph():
    graph = StateGraph(AtlasState)
    graph.add_node("triage", triage_node)
    graph.add_node("execute", agent_execution_node)
    graph.add_node("decide", decision_node)
    graph.add_node("respond", respond_node)

    graph.set_entry_point("triage")
    graph.add_edge("triage", "execute")
    graph.add_edge("execute", "decide")
    graph.add_edge("decide", "respond")
    graph.add_edge("respond", END)

    return graph.compile()


atlas_graph = build_graph()


def run_atlas(event: dict, voice_query: str = "") -> dict:
    initial_state: AtlasState = {
        "event": event,
        "triage_result": None,
        "selected_agents": [],
        "agent_results": {},
        "incident_id": None,
        "final_response": None,
        "spoken_response": None,
        "requires_approval": False,
        "approved": False,
        "approved_actions": [],
        "pending_approval": [],
        "overall_threat": None,
        "voice_query": voice_query,
        "memory_context": [],
        "recommendations": [],
        "decision_reasoning": "",
        "ip_pattern": {},
        "decision_detail": {},
    }
    return atlas_graph.invoke(initial_state)
