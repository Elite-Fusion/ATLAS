"""
Decision Making Agent — ATLAS Multi-Agent System
Synthesises all specialist agent findings, computes risk score,
selects response actions, and applies guardrails.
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

HIGH_RISK_ACTIONS = {"block_ip", "lock_account", "isolate_machine", "quarantine_file", "disable_session", "force_reset"}

SYSTEM_PROMPT = f"""You are the AI SOC Decision Engine for ATLAS protecting {HOSTNAME}.

You receive structured findings from multiple security agents and must:
1. Correlate findings — group those sharing the same IP, user, or attack pattern
2. Identify the root cause
3. Calculate risk score 0-100:
   - severity: critical=40, high=25, medium=15, low=5
   - multiply by confidence
   - +5 per additional supporting agent
   - +10 if firewall disabled
   - cap at 100
4. Classify: LOW(<25), MEDIUM(25-49), HIGH(50-74), CRITICAL(75+)
5. Select response actions
6. Apply guardrails — NEVER act against: 127.0.0.1, ::1, 10.x, 192.168.x, 172.16-31.x,
   SYSTEM account, LOCAL SERVICE, explorer.exe, winlogon.exe, lsass.exe

High-risk actions requiring admin approval: block_ip, lock_account, isolate_machine, quarantine_file, disable_session, force_reset

Output ONLY valid JSON:
{{
  "incident_type": "",
  "root_cause": "",
  "severity": "low|medium|high|critical",
  "risk_score": 0,
  "business_impact": "",
  "recommended_actions": [],
  "approved_actions": [],
  "pending_approval": [],
  "requires_admin_approval": false,
  "reasoning": "",
  "supporting_agents": [],
  "confidence": 0.0,
  "recommendations": [""]
}}"""


def _call_llm(prompt: str) -> str:
    resp = _client.chat.completions.create(
        model="nvidia/llama-3.3-nemotron-super-49b-v1",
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
    return {
        "incident_type": "unknown", "root_cause": "parse failed",
        "severity": "medium", "risk_score": 25,
        "approved_actions": ["monitor"], "pending_approval": [],
        "requires_admin_approval": False, "confidence": 0.5,
        "reasoning": "Decision engine parse failed — defaulting to monitor",
        "recommendations": [],
    }


def run(event: dict, agent_results: dict) -> dict:
    """
    Synthesise all agent findings into a final decision.
    """
    prompt = (
        f"Event on {HOSTNAME}:\n{json.dumps(event, indent=2)}\n\n"
        f"Agent findings:\n{json.dumps(agent_results, indent=2)}\n\n"
        f"Synthesise all findings into a final incident decision."
    )
    raw = _call_llm(prompt)
    return _parse(raw)
