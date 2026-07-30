# ATLAS-AgentVerse

**ATLAS** (Adaptive Threat & Log Analysis System) — AI-powered Cybersecurity SOC Agent

Powered by NVIDIA NIM (Nemotron Nano 8B + Nemotron Super 49B) via the OpenAI-compatible API.

---

## Problem Statement

Design an AI agent system that monitors a machine in real time, detects cybersecurity threats
(brute force, malware, port scans, phishing, data exfiltration, etc.), makes intelligent
response decisions, and communicates findings via voice — all with guardrails to prevent
accidental damage to protected system resources.

---

## Folder Structure

```
ATLAS-AgentVerse/
├── Single-Agent/
│   └── atlas_single_agent.py       ← One agent handles the full pipeline
│
├── Multi-Agent/
│   ├── atlas_multi_agent.py        ← Orchestrator (run this)
│   ├── triage_agent.py             ← Classifies event, selects specialist agents
│   ├── firewall_agent.py           ← Firewall-level threat response
│   ├── threat_intel_agent.py       ← MITRE ATT&CK mapping, threat actor profiling
│   ├── network_monitor_agent.py    ← C2, exfiltration, reverse shell detection
│   ├── malware_detection_agent.py  ← Malware, ransomware, fileless attack detection
│   ├── login_monitor_agent.py      ← Brute force, after-hours, unknown account detection
│   ├── forensics_agent.py          ← Attack timeline reconstruction
│   ├── decision_making_agent.py    ← Risk scoring, action selection, guardrails
│   └── voice_response_agent.py     ← JARVIS-style spoken response generation
│
├── requirements.txt
└── README.md
```

---

## Single-Agent vs Multi-Agent

| | Single Agent | Multi Agent |
|---|---|---|
| **File** | `atlas_single_agent.py` | `atlas_multi_agent.py` |
| **Approach** | One LLM call handles triage + analysis + decision + voice | 8 specialist agents collaborate in parallel |
| **Speed** | Faster (1 LLM call) | Slower but more thorough (parallel calls) |
| **Accuracy** | Good for simple events | Better for complex, multi-vector attacks |
| **Agents** | 1 | 8 (triage + 6 specialists + decision + voice) |

---

## Setup

### 1. Prerequisites

- Python 3.11+
- NVIDIA NIM API key — get one free at https://build.nvidia.com

### 2. Install dependencies

```bash
cd ATLAS-AgentVerse
pip install -r requirements.txt
```

### 3. Configure environment

Create a `.env` file in `ATLAS-AgentVerse/` (or use the root `.env`):

```env
NVIDIA_API_KEY_SUPER=nvapi-your-key-here
```

---

## How to Run

### Single Agent

```bash
cd ATLAS-AgentVerse/Single-Agent
python atlas_single_agent.py
```

### Multi Agent

```bash
cd ATLAS-AgentVerse/Multi-Agent
python atlas_multi_agent.py
```

Both scripts include a sample `brute_force` event as a demo. You can replace it with any event dict.

---

## Sample Event Input

```python
event = {
    "type": "brute_force",       # brute_force | port_scan | malware | phishing | ddos | ...
    "severity": "high",
    "source_ip": "203.0.113.45",
    "target_user": "admin",
    "failed_logins": 25,
    "timestamp": "2025-01-01T03:15:00Z",
    "source": "real_capture",
    "is_anomaly": True,
}
```

Supported event types: `brute_force`, `port_scan`, `ddos`, `sql_injection`, `phishing`,
`malware`, `xss`, `reverse_shell`, `privilege_escalation`, `insider_threat`,
`data_exfiltration`, `weak_password`, `security_posture`

---

## Multi-Agent Pipeline

```
Security Event
      │
      ▼
 Triage Agent          ← classifies event, selects specialist agents
      │
      ▼ (parallel)
 ┌────┴──────────────────────────────────────────┐
 │  FirewallAgent        ThreatIntelAgent         │
 │  NetworkMonitorAgent  MalwareDetectionAgent    │
 │  LoginMonitorAgent    ForensicsAgent           │
 └────┬──────────────────────────────────────────┘
      │
      ▼
 Decision Making Agent  ← risk score, guardrails, action selection
      │
      ▼
 Voice Response Agent   ← JARVIS-style spoken summary
```

---

## Guardrails

The system **never** takes action against:
- Private IPs: `127.0.0.1`, `::1`, `10.x`, `192.168.x`, `172.16-31.x`
- Protected accounts: `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`
- Critical processes: `explorer.exe`, `winlogon.exe`, `lsass.exe`, `services.exe`, `csrss.exe`

High-risk actions (`block_ip`, `lock_account`, `isolate_machine`, `quarantine_file`) always
require administrator approval before execution.

---

## NVIDIA Models Used

| Model | Role |
|-------|------|
| `meta/llama-3.1-8b-instruct` (Nano) | Fast triage, firewall, network, login, voice agents |
| `nvidia/llama-3.3-nemotron-super-49b-v1` (Super) | Forensics, decision making, deep reasoning |
