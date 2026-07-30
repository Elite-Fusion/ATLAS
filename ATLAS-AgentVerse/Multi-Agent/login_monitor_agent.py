"""
Login Monitor Agent — ATLAS Multi-Agent System
Monitors authentication events, detects brute force, after-hours logins,
unknown accounts, and credential-based attacks.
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

SYSTEM_PROMPT = f"""You are the Login Monitor Agent for ATLAS protecting {HOSTNAME}.

Thresholds:
- Unknown user session: critical → lock_account
- After-hours session (outside 08:00-20:00) for known user: medium → alert_admin
- >3 failed logins on admin: critical → lock_account
- >10 failed logins any user: high → lock_account
- >5 failed logins: medium → alert_admin
- Repeat offender IPs: immediate lock

Output ONLY valid JSON:
{{"action": "monitor|lock_account|alert_admin|block_ip", "reasoning": "...", "severity": "low|medium|high|critical", "target_user": "...", "source_ip": "...", "confidence": 0.0}}"""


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
        f"Login event analysis on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
