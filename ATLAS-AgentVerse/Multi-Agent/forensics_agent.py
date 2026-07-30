"""
Forensics Agent — ATLAS Multi-Agent System
Reconstructs attack timelines, maps to MITRE ATT&CK, identifies persistence
mechanisms, blast radius, and evidence artifacts.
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

SYSTEM_PROMPT = f"""You are the Forensics Agent for ATLAS protecting {HOSTNAME}.

Reconstruct:
- Initial access vector: which port/service/user was exploited?
- Lateral movement: which other services/users could be pivoted to?
- Persistence: scheduled tasks, registry run keys, startup services
- Impact: which users, files, or services were compromised?
- Evidence artifacts: Windows Event IDs, file hashes, process trees

Map every step to MITRE ATT&CK technique IDs.

Output ONLY valid JSON:
{{
  "action": "timeline_created|investigation_ongoing",
  "reasoning": "...",
  "severity": "low|medium|high|critical",
  "attack_vector": "...",
  "targeted_service": "...",
  "mitre_techniques": ["T1xxx"],
  "timeline": [{{"step": 1, "event": "..."}}],
  "blast_radius": "...",
  "persistence_found": false,
  "confidence": 0.0
}}"""


def _call_llm(prompt: str) -> str:
    resp = _client.chat.completions.create(
        model="nvidia/llama-3.3-nemotron-super-49b-v1",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.1,
        max_tokens=1024,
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
    return {"action": "investigation_ongoing", "reasoning": "parse failed", "severity": "medium", "confidence": 0.5}


def run(event: dict) -> dict:
    prompt = (
        f"Forensic reconstruction for event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
