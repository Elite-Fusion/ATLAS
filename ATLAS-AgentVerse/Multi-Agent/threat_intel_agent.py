"""
Threat Intel Agent — ATLAS Multi-Agent System
Maps threats to MITRE ATT&CK, profiles threat actors, assesses targeting.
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

SYSTEM_PROMPT = f"""You are the Threat Intelligence Agent for ATLAS protecting {HOSTNAME}.

Assess:
- Is the source IP known malicious (Tor exit, botnet, APT infrastructure)?
- Does the attack pattern match known TTPs in MITRE ATT&CK?
- Is this targeted at this machine specifically or opportunistic?
- Map to MITRE ATT&CK technique IDs

Output ONLY valid JSON:
{{"action": "escalate|monitor", "reasoning": "...", "severity": "low|medium|high|critical", "mitre_tactic": "...", "mitre_technique": "...", "threat_actor_profile": "...", "confidence": 0.0}}"""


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
    return {"action": "monitor", "reasoning": "parse failed", "severity": "low", "confidence": 0.5}


def run(event: dict) -> dict:
    prompt = (
        f"Threat intelligence analysis for event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
