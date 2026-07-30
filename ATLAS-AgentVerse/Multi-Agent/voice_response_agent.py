"""
Voice Response Agent — ATLAS Multi-Agent System
Converts the final security decision into a JARVIS-style spoken response.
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

SYSTEM_PROMPT = f"""You are the Voice Interface for ATLAS — AI Security Commander for {HOSTNAME}.

You speak like JARVIS: calm, precise, authoritative.
Rules:
- Maximum 2 sentences
- Name the actual hostname and what was detected
- No jargon (say "blocked the attacker" not "applied ACL rule")
- End with current status: "All systems secure." or "Awaiting your approval."
- If critical: slightly more urgent, still calm

Output ONLY valid JSON:
{{"action": "responded", "spoken_response": "...", "severity": "low|medium|high|critical"}}"""


def _call_llm(prompt: str) -> str:
    resp = _client.chat.completions.create(
        model="meta/llama-3.1-8b-instruct",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        temperature=0.3,
        max_tokens=200,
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
    return {"action": "responded", "spoken_response": raw[:200], "severity": "medium"}


def run(event: dict, decision: dict) -> dict:
    """
    Generate a spoken response from the final decision.
    """
    prompt = (
        f"Security event: {event.get('type', 'unknown')} on {HOSTNAME}. "
        f"Severity: {decision.get('severity', 'medium')}. "
        f"Actions taken: {decision.get('approved_actions', [])}. "
        f"Awaiting approval: {decision.get('pending_approval', [])}. "
        f"Summary: {decision.get('reasoning', '')[:300]}"
    )
    raw = _call_llm(prompt)
    return _parse(raw)
