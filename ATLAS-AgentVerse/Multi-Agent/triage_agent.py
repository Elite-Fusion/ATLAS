"""
Triage Agent — ATLAS Multi-Agent System
Classifies the incoming event, selects which specialist agents to invoke,
and escalates severity based on memory patterns.
"""

import json
import re
import socket
from openai import OpenAI
import os
from dotenv import load_dotenv

load_dotenv()

HOSTNAME = socket.gethostname()

_client = OpenAI(
    base_url="https://integrate.api.nvidia.com/v1",
    api_key=os.environ["NVIDIA_API_KEY_SUPER"],
    timeout=30.0,
    max_retries=1,
)

# Rule-based agent routing — LLM never overrides this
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

SYSTEM_PROMPT = f"""You are the Triage Agent for ATLAS protecting {HOSTNAME}.

Your ONLY job is to classify the event and assess initial severity.
You do NOT select agents — that is done by rule-based routing.

Output ONLY valid JSON:
{{
  "event_type": "",
  "severity": "low|medium|high|critical",
  "confidence": 0.0,
  "reasoning": "",
  "is_targeted": false,
  "is_recurring": false
}}"""


def _call_llm(prompt: str) -> str:
    resp = _client.chat.completions.create(
        model="meta/llama-3.1-8b-instruct",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.1,
        max_tokens=512,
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
    return {"event_type": "unknown", "severity": "medium", "confidence": 0.5, "reasoning": "parse failed"}


def run(event: dict) -> dict:
    """
    Triage the event.
    Returns: triage result with selected_agents list.
    """
    prompt = (
        f"Classify this security event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    result = _parse(raw)

    etype = event.get("type", result.get("event_type", "unknown"))
    selected_agents = EVENT_AGENT_MAP.get(etype, ["log_analysis", "threat_intel"])

    # Severity escalation from event fields
    severity = event.get("severity", result.get("severity", "medium"))

    return {
        "event_type":      etype,
        "severity":        severity,
        "confidence":      result.get("confidence", 0.7),
        "reasoning":       result.get("reasoning", ""),
        "selected_agents": selected_agents,
        "is_targeted":     result.get("is_targeted", False),
        "is_recurring":    result.get("is_recurring", False),
    }
