from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

doc = Document()

# ── Page margins ──────────────────────────────────────────────────────────────
section = doc.sections[0]
section.page_width  = Inches(11)
section.page_height = Inches(8.5)
for attr in ("left_margin","right_margin","top_margin","bottom_margin"):
    setattr(section, attr, Inches(0.75))

# ── Helpers ───────────────────────────────────────────────────────────────────
def heading(text, level=1, color=RGBColor(0x1E,0x3A,0x5F)):
    p = doc.add_heading(text, level=level)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER if level == 1 else WD_ALIGN_PARAGRAPH.LEFT
    for run in p.runs:
        run.font.color.rgb = color
    return p

def para(text, bold=False, size=10, color=None, mono=False):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = bold
    run.font.size = Pt(size)
    if color:
        run.font.color.rgb = color
    if mono:
        run.font.name = "Courier New"
    return p

def code_block(text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.3)
    run = p.add_run(text)
    run.font.name = "Courier New"
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor(0x1A,0x1A,0x2E)
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), "F0F4F8")
    p._p.get_or_add_pPr().append(shading)
    return p

def section_box(title, items, title_color=RGBColor(0x1E,0x3A,0x5F)):
    heading(title, level=2, color=title_color)
    for item in items:
        p = doc.add_paragraph(style="List Bullet")
        run = p.add_run(item)
        run.font.size = Pt(10)

def divider():
    doc.add_paragraph("─" * 110)

# ── Title ─────────────────────────────────────────────────────────────────────
heading("ATLAS VOICE — System Architecture", level=1)
para("AI-Powered Security Operations Center | Real-Time Threat Detection & Autonomous Response",
     bold=True, size=11, color=RGBColor(0x4A,0x90,0xD9))
doc.add_paragraph()

# ── 1. Overview ───────────────────────────────────────────────────────────────
heading("1. System Overview", level=2)
para(
    "ATLAS (Autonomous Threat & Log Analysis System) is a full-stack AI Security Operations Center. "
    "It captures real-time network traffic and Windows login events, scores them with an ML classifier, "
    "routes anomalies through a LangGraph multi-agent pipeline, and autonomously executes remediation "
    "actions — all surfaced on a live React dashboard with JARVIS-style voice responses.",
    size=10
)
doc.add_paragraph()

# ── 2. High-Level Flow ────────────────────────────────────────────────────────
heading("2. High-Level Data Flow", level=2)
code_block(
"""Real-World Events
      │
      ├─► Network Capture (pcap)  ──► ML Anomaly Scorer ──┐
      └─► Windows Event Log (4624/4625/4648…)             │
                                                           ▼
                                              LangGraph Pipeline
                                         ┌──────────────────────────┐
                                         │  Triage → Agents →       │
                                         │  Decision → Respond      │
                                         └──────────┬───────────────┘
                          ┌─────────────────────────┼──────────────────────┐
                          ▼                         ▼                      ▼
                   Supabase DB            Action Executor          WebSocket Broadcast
                (events/incidents/      (block_ip, lock_account,    → React Dashboard
                 memory/decisions)       isolate_machine…)          → Voice Response
"""
)

# ── 3. Frontend ───────────────────────────────────────────────────────────────
heading("3. Frontend  (React + Vite + TypeScript + Tailwind)", level=2)
section_box("Pages", [
    "Overview — live threat stats, event stream, system health",
    "Agents — agent activity grid, per-agent detail",
    "Incidents — incident panel, attack timeline",
    "Intelligence — threat intel, AI recommendations",
    "NetworkMonitor — network topology, blocked IPs",
    "Voice — voice panel, waveform, voice history",
])
section_box("Key Components", [
    "useAtlas.tsx — central hook: WebSocket + REST polling",
    "EventStream — real-time event feed via /ws WebSocket",
    "AgentActivity — live agent status grid",
    "DecisionLog — LLM reasoning output per incident",
    "VoicePanel / Waveform — STT input + TTS playback",
    "MemoryPanel — past incident recall display",
    "NetworkTopology — live network graph",
])
para("Auth: every REST call includes X-API-Key header (VITE_ATLAS_API_KEY from .env).", size=9)

# ── 4. Backend ────────────────────────────────────────────────────────────────
heading("4. Backend  (FastAPI + Python)", level=2)
section_box("API Routers", [
    "/voice   — STT upload, TTS playback, voice query → run_atlas()",
    "/dashboard — incidents, agent actions, decision logs, memory",
    "/network  — network events, blocked IPs, topology",
    "/login    — login events, login stats",
    "/firewall — firewall rules, collector status",
])
section_box("Middleware", [
    "CORS — restricted to ALLOWED_ORIGINS (.env)",
    "API Key Auth — X-API-Key header required on all routes except /health, /ws",
])
section_box("Startup Threads", [
    "Pipeline Thread — network capture → ML score → run_atlas() → WebSocket broadcast",
    "Login Monitor Thread — polls Windows Security Event Log every 5 s → broadcast + run_atlas() for medium/high",
])

# ── 5. LangGraph Pipeline ─────────────────────────────────────────────────────
heading("5. LangGraph Pipeline  (master_graph.py)", level=2)
code_block(
"""  ┌─────────┐    ┌──────────────────────┐    ┌──────────┐    ┌──────────┐
  │ TRIAGE  │───►│  AGENT EXECUTION     │───►│ DECISION │───►│ RESPOND  │──► END
  └─────────┘    │  (parallel threads)  │    └──────────┘    └──────────┘
                 └──────────────────────┘
"""
)

section_box("Triage Node", [
    "Rule-based agent routing via EVENT_AGENT_MAP (never LLM-controlled)",
    "Memory recall — last 2 similar incidents from atlas_memory",
    "Severity escalation for recurring threats / repeat-offender IPs",
    "Insert incident record into Supabase",
])
section_box("Agent Execution Node  (ThreadPoolExecutor, max 6 workers)", [
    "login_monitor, firewall, incident_response, log_analysis",
    "threat_intel, network_monitor, malware_detection, phishing_detection",
    "forensics, password_security, insider_threat, report_generation",
    "voice_assistant, decision_making",
    "Each agent result stored to agent_actions table",
])
section_box("Decision Node", [
    "Deterministic risk score 0–100 (severity + confidence + agent count + memory + ML score)",
    "Guardrail filter — blocks actions against protected IPs, accounts, processes",
    "LLM deep reasoning — Nemotron Super 49B synthesises root cause + business impact",
    "Confidence gate — destructive actions require confidence > 0.80 AND 2+ supporting agents",
    "Repeat-offender auto-execute — skips approval if IP seen 3+ times in memory",
])
section_box("Respond Node", [
    "Executes approved actions via Action Executor",
    "Generates JARVIS-style spoken response (Nemotron Nano 8B)",
    "Persists decision log + stores incident memory in Supabase",
    "Broadcasts final payload over WebSocket to all dashboard clients",
])

# ── 6. Agents ─────────────────────────────────────────────────────────────────
heading("6. Security Agents", level=2)
agents = [
    ("login_monitor",      "Detects brute-force, credential stuffing, anomalous logins"),
    ("firewall",           "Analyses firewall events, recommends block_ip rules"),
    ("incident_response",  "Coordinates containment and recovery steps"),
    ("log_analysis",       "Parses system/application logs for IOCs"),
    ("threat_intel",       "Enriches events with MITRE ATT&CK tactics and threat context"),
    ("network_monitor",    "Detects port scans, DDoS, reverse shells, data exfiltration"),
    ("malware_detection",  "Identifies malware signatures, suspicious processes/files"),
    ("phishing_detection", "Analyses URLs, email headers, and payloads for phishing"),
    ("forensics",          "Deep-dives artefacts for root-cause evidence"),
    ("password_security",  "Flags weak passwords, credential reuse, policy violations"),
    ("insider_threat",     "Detects anomalous user behaviour and data access patterns"),
    ("report_generation",  "Produces structured incident reports"),
    ("voice_assistant",    "Handles natural-language operator queries"),
    ("decision_making",    "Final synthesis agent feeding the Decision node"),
]
for name, desc in agents:
    p = doc.add_paragraph(style="List Bullet")
    r1 = p.add_run(f"{name:<22}")
    r1.font.name = "Courier New"
    r1.font.size = Pt(9)
    r1.bold = True
    r2 = p.add_run(f"— {desc}")
    r2.font.size = Pt(10)

# ── 7. LLM Layer ──────────────────────────────────────────────────────────────
heading("7. LLM Layer  (NVIDIA NIM API)", level=2)
section_box("Models", [
    "Nemotron Nano 8B  (meta/llama-3.1-8b-instruct) — fast_triage(), voice_synthesis()",
    "Nemotron Super 49B (nvidia/llama-3.3-nemotron-super-49b-v1) — deep_reasoning() in Decision node",
])
para("Both models accessed via OpenAI-compatible client pointed at https://integrate.api.nvidia.com/v1", size=9)

# ── 8. Action Executor ────────────────────────────────────────────────────────
heading("8. Action Executor  (executor.py)", level=2)
actions = [
    ("block_ip",        "netsh advfirewall (Windows) / iptables (Linux) — blocks inbound+outbound"),
    ("lock_account",    "net user /active:no (Windows) / usermod --lock (Linux)"),
    ("kill_process",    "taskkill /F /PID (Windows) / kill -9 (Linux)"),
    ("quarantine_file", "Moves file to C:\\ATLAS_Quarantine / /var/atlas_quarantine"),
    ("isolate_machine", "Sets firewall policy to blockinbound,blockoutbound — allows loopback only"),
    ("disable_session", "quser + logoff (Windows) / pkill -u (Linux)"),
    ("force_reset",     "net user /logonpasswordchg:yes (Windows) / chage -d 0 (Linux)"),
]
for action, desc in actions:
    p = doc.add_paragraph(style="List Bullet")
    r1 = p.add_run(f"{action:<20}")
    r1.font.name = "Courier New"
    r1.font.size = Pt(9)
    r1.bold = True
    r2 = p.add_run(f"— {desc}")
    r2.font.size = Pt(10)

# ── 9. Memory System ──────────────────────────────────────────────────────────
heading("9. Memory System  (atlas_memory.py)", level=2)
section_box("Functions", [
    "store_incident_memory() — saves fingerprint + agent summary to atlas_memory table",
    "recall_similar()        — retrieves last N incidents of same type for agent context",
    "get_threat_pattern()    — recurrence stats → triggers severity escalation if seen 3+ times",
    "get_ip_pattern()        — repeat-offender detection → auto-execute gate (threshold: 3 hits)",
])

# ── 10. Database ──────────────────────────────────────────────────────────────
heading("10. Database  (Supabase / PostgreSQL)", level=2)
section_box("Tables", [
    "events          — raw scored events from pipeline",
    "incidents       — incident records with title + severity",
    "agent_actions   — per-agent results and executed actions",
    "decision_logs   — full LLM reasoning + action plan JSON",
    "atlas_memory    — incident fingerprints for memory recall",
    "login_events    — Windows login event records",
    "network_events  — captured network anomalies",
    "firewall_rules  — active firewall block rules",
])

# ── 11. Data Sources ──────────────────────────────────────────────────────────
heading("11. Data Sources & Collectors", level=2)
section_box("Collectors", [
    "network/capture.py      — live packet capture → event queue",
    "login/monitor.py        — Windows Security Event Log (IDs: 4624, 4625, 4648, 4720…)",
    "firewall/collector.py   — Windows Firewall log parser",
    "ml/score_event.py       — KDD-trained Random Forest → is_anomaly + ml_score",
    "event_sim/pipeline.py   — synthetic event generator for dev/testing",
    "mcp_servers/atlas_mcp_server.py — MCP protocol server for external tool integration",
])

# ── 12. Security Controls ─────────────────────────────────────────────────────
heading("12. Security Controls & Guardrails", level=2)
section_box("Guardrails", [
    "Protected IPs: 127.0.0.1, ::1, 10.x, 192.168.x, 172.16-31.x, gateway — never blocked",
    "Protected accounts: SYSTEM, LOCAL SERVICE, NETWORK SERVICE — never locked",
    "Protected processes: explorer.exe, winlogon.exe, lsass.exe, services.exe — never killed",
    "Confidence gate: destructive actions require confidence > 0.80 AND 2+ supporting agents",
    "High-risk actions (block_ip, isolate_machine, etc.) require admin approval by default",
    "Repeat-offender exception: auto-execute approved if IP seen 3+ times in memory",
    "Rate limiting: VOICE_RATE_LIMIT=10 requests per VOICE_RATE_WINDOW=60 seconds",
])

# ── 13. Environment Config ────────────────────────────────────────────────────
heading("13. Environment Configuration  (.env)", level=2)
section_box("Key Variables", [
    "NVIDIA_API_KEY_SUPER / NVIDIA_API_KEY_NANO — LLM API keys",
    "SUPABASE_URL / SUPABASE_SERVICE_KEY        — database connection",
    "ATLAS_API_KEY / VITE_ATLAS_API_KEY         — frontend↔backend auth",
    "ALLOWED_ORIGINS                            — CORS whitelist",
    "VOICE_RATE_LIMIT / VOICE_RATE_WINDOW       — voice endpoint rate limiting",
    "PORCUPINE_ACCESS_KEY                       — always-on wake word (Phase 2)",
    "GMAIL_ENABLED / GMAIL_POLL_INTERVAL        — Gmail scanner integration",
    "CHROME_DEBUG_PORT / CHROME_AUTO_LAUNCH     — browser monitoring",
    "ALERT_SMTP_* / ALERT_SLACK_WEBHOOK         — critical alert notifications",
])

# ── Save ──────────────────────────────────────────────────────────────────────
out = r"d:\ATLAS-VOICE-main\ATLAS-VOICE-main\docs\ATLAS_Architecture.docx"
doc.save(out)
print(f"Saved: {out}")
