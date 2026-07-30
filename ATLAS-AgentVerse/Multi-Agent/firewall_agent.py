"""
Firewall Agent — ATLAS Multi-Agent System
Analyses network events and recommends firewall-level responses.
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

SYSTEM_PROMPT = f"""You are the Firewall Agent for ATLAS protecting {HOSTNAME}.

Rules:
- NEVER block private ranges: 10.x, 192.168.x, 172.16-31.x, 127.x
- For DDoS: rate_limit first; block_ip if >5000 req/sec
- For brute_force: block_ip if >20 failed attempts; alert_admin if >5
- For port_scan: rate_limit if <100 ports; block_ip if >100 ports
- For sql_injection / xss / reverse_shell: always block_ip immediately
- If firewall is DISABLED, flag as critical finding

Output ONLY valid JSON:
{{"action": "allow|block_ip|rate_limit|alert_admin", "reasoning": "...", "severity": "low|medium|high|critical", "target_ip": "...", "target_port": null, "confidence": 0.0}}"""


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
        f"Firewall analysis for event on {HOSTNAME}:\n"
        f"{json.dumps(event, indent=2)}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
