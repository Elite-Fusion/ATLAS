"""
Network Monitor Agent — ATLAS Multi-Agent System
Monitors network traffic patterns, detects C2 communication, data exfiltration,
reverse shells, and anomalous connections.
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

SYSTEM_PROMPT = f"""You are the Network Monitor Agent for ATLAS protecting {HOSTNAME}.

Assess:
- Port scans targeting known open ports → critical
- Outbound connections to suspicious ports (4444, 1337, 9001, 31337) → reverse shell
- High-volume outbound traffic → data exfiltration
- Connections to unexpected external IPs → C2 communication
- Unusual protocols on known service ports → protocol abuse

Output strict JSON:
{{"action": "monitor|block_ip|isolate_machine|alert_admin", "reasoning": "...", "severity": "low|medium|high|critical", "affected_port": null, "destination_ip": null, "confidence": 0.0}}"""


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
        f"Network traffic analysis for event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
