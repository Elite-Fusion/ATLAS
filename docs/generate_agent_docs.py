from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import os

OUTPUT_DIR = r"D:\ATLAS-VOICE-main\ATLAS-VOICE-main\docs\Agent-Docs"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def set_heading(doc, text, level=1, color=RGBColor(0x1F, 0x3A, 0xA8)):
    p = doc.add_heading(text, level=level)
    for run in p.runs:
        run.font.color.rgb = color
        run.font.bold = True
    return p

def add_body(doc, text):
    p = doc.add_paragraph(text)
    p.style.font.size = Pt(11)
    return p

def add_bullet(doc, text):
    p = doc.add_paragraph(text, style="List Bullet")
    p.style.font.size = Pt(11)
    return p

def add_code(doc, text):
    p = doc.add_paragraph(text)
    p.style = doc.styles["Normal"]
    for run in p.runs:
        run.font.name = "Courier New"
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x2E, 0x86, 0xAB)
    p.paragraph_format.left_indent = Inches(0.4)
    return p

def title_page(doc, agent_name, subtitle, emoji):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"{emoji} ATLAS — {agent_name}")
    run.font.size = Pt(28)
    run.font.bold = True
    run.font.color.rgb = RGBColor(0x1F, 0x3A, 0xA8)

    p2 = doc.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = p2.add_run(subtitle)
    r2.font.size = Pt(14)
    r2.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

    doc.add_paragraph()
    p3 = doc.add_paragraph()
    p3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r3 = p3.add_run("ATLAS Multi-Agent Cybersecurity System  |  Powered by NVIDIA NIM")
    r3.font.size = Pt(11)
    r3.font.color.rgb = RGBColor(0x76, 0xB9, 0x00)
    r3.font.bold = True
    doc.add_page_break()

# ─────────────────────────────────────────────
# 1. FIREWALL AGENT
# ─────────────────────────────────────────────
def create_firewall():
    doc = Document()
    title_page(doc, "Firewall Agent", "Autonomous Perimeter Defense & Network Threat Response System", "🔥")

    set_heading(doc, "🧭 1. Agent Identity & Mission Profile")
    add_bullet(doc, "Agent Codename: firewall")
    add_bullet(doc, "Operational Domain: Cybersecurity — Network Security & Perimeter Defense")
    add_bullet(doc, "Mission Statement: Analyse all inbound and outbound network events in real time and autonomously enforce firewall-level responses to protect the host machine from external threats.")
    add_bullet(doc, "Deployment Context: Runs as a specialist agent inside the ATLAS Multi-Agent pipeline, invoked by the Triage Agent for brute_force, port_scan, DDoS, SQL injection, XSS, and reverse_shell events.")

    set_heading(doc, "🤖 2. AI Engine & Model Architecture")
    add_bullet(doc, "Primary LLM: meta/llama-3.1-8b-instruct (Nemotron Nano 8B)")
    add_bullet(doc, "Model Tier: Fast Triage — low latency, high throughput")
    add_bullet(doc, "Inference Endpoint: https://integrate.api.nvidia.com/v1")
    add_bullet(doc, "Framework & SDK: OpenAI-compatible Python SDK via NVIDIA NIM")
    add_bullet(doc, "Temperature: 0.1 | Max Tokens: 512")

    set_heading(doc, "🛠️ 3. Technology Stack & Dependencies")
    for t in ["Python 3.11+", "NVIDIA NIM API (OpenAI-compatible)", "openai>=1.0.0", "python-dotenv", "FastAPI (backend integration)", "LangGraph (orchestration layer)", "Supabase (action persistence)"]:
        add_bullet(doc, t)

    set_heading(doc, "🎯 4. Core Threat Detection Capabilities")
    add_body(doc, "Attack Vectors Monitored:")
    for v in ["DDoS floods — rate_limit first; block_ip if >5000 req/sec", "Brute Force — block_ip if >20 failed attempts; alert_admin if >5", "Port Scan — rate_limit if <100 ports; block_ip if >100 ports", "SQL Injection — immediate block_ip", "XSS Attacks — immediate block_ip", "Reverse Shell — immediate block_ip", "Privilege Escalation — block_ip + alert_admin"]:
        add_bullet(doc, v)
    add_body(doc, "Detection Signatures: Source IP reputation, attack type classification, port targeting, request volume thresholds.")
    add_body(doc, "Real-Time Response Triggers: Confidence-based action selection with severity escalation on repeat offender IPs from memory.")

    set_heading(doc, "⚖️ 5. Decision Logic & Response Thresholds")
    add_body(doc, "Threat Classification Matrix:")
    for r in ["CRITICAL → block_ip immediately (SQL injection, XSS, reverse shell)", "HIGH → block_ip (brute force >20 attempts, port scan >100 ports)", "MEDIUM → alert_admin (brute force >5 attempts, port scan <100 ports)", "LOW → rate_limit or monitor"]:
        add_bullet(doc, r)
    add_body(doc, "Confidence Scoring: LLM outputs a confidence float (0.0–1.0) used by the Decision Making Agent for risk score calculation.")

    set_heading(doc, "🛡️ 6. Guardrail & Safety Enforcement Layer")
    add_body(doc, "Protected IP Ranges — NEVER blocked:")
    for ip in ["127.0.0.1 / ::1 (loopback)", "10.x.x.x (private class A)", "192.168.x.x (private class C)", "172.16.x.x – 172.31.x.x (private class B)", "Machine's own IPs and gateway IP"]:
        add_bullet(doc, ip)
    add_body(doc, "Immutable Safety Rules: Firewall agent cannot override protected ranges regardless of LLM output.")
    add_body(doc, "Override Prevention: Guardrail filter in Decision Making Agent strips any protected-IP actions before execution.")

    set_heading(doc, "📥 7. Event Ingestion & 📤 Structured Output Schema")
    add_body(doc, "Input Event Payload (example):")
    add_code(doc, '{\n  "type": "brute_force",\n  "severity": "high",\n  "source_ip": "203.0.113.45",\n  "target_user": "admin",\n  "failed_logins": 25,\n  "timestamp": "2025-01-01T03:15:00Z"\n}')
    add_body(doc, "Output JSON Response Schema:")
    add_code(doc, '{\n  "action": "block_ip",\n  "reasoning": "25 failed logins from external IP targeting admin account",\n  "severity": "high",\n  "target_ip": "203.0.113.45",\n  "target_port": null\n}')

    set_heading(doc, "🔄 8. Autonomous Decision Loop")
    for s in ["1. Triage Agent classifies event and routes to Firewall Agent", "2. BaseAgent._full_system_prompt() prepends machine context header", "3. LLM (Nano 8B) receives event JSON + system prompt", "4. LLM returns structured JSON action decision", "5. _parse() extracts and validates JSON response", "6. On parse failure: fallback to monitor with low severity", "7. Result passed to Decision Making Agent for final risk scoring"]:
        add_bullet(doc, s)

    set_heading(doc, "🗺️ 9. MITRE ATT&CK Framework Alignment")
    add_body(doc, "Mapped Tactics:")
    for t in ["Initial Access (TA0001)", "Credential Access (TA0006)", "Discovery (TA0007)", "Command and Control (TA0011)"]:
        add_bullet(doc, t)
    add_body(doc, "Mapped Techniques:")
    for t in ["T1190 — Exploit Public-Facing Application", "T1110 — Brute Force", "T1046 — Network Service Discovery", "T1071 — Application Layer Protocol"]:
        add_bullet(doc, t)

    set_heading(doc, "🔗 10. ATLAS Multi-Agent Pipeline Integration")
    add_body(doc, "Position in Orchestration Flow: Specialist Agent — invoked in parallel after Triage Agent classification.")
    add_body(doc, "Upstream: Triage Agent selects Firewall Agent based on event type (brute_force, port_scan, ddos, sql_injection, xss, reverse_shell).")
    add_body(doc, "Downstream: Firewall Agent result is consumed by Decision Making Agent which synthesises all specialist findings into a final risk score and action plan.")

    set_heading(doc, "🌐 11. Live Demo & Access")
    add_bullet(doc, "Live Demo URL: http://localhost:5173/agents/firewall")
    add_bullet(doc, "Navigate to: ATLAS Dashboard → Agent Fleet → Firewall Agent")
    add_bullet(doc, "Tabs Available: Live Firewall | Actions | Incidents | Activity Log")

    set_heading(doc, "🧪 12. Sample Threat Scenario")
    add_body(doc, "Sample Input Event:")
    add_code(doc, '{\n  "type": "brute_force",\n  "severity": "high",\n  "source_ip": "203.0.113.45",\n  "target_user": "admin",\n  "failed_logins": 25\n}')
    add_body(doc, "Expected Agent Response:")
    add_code(doc, '{\n  "action": "block_ip",\n  "reasoning": "25 failed login attempts from 203.0.113.45 targeting admin — exceeds block threshold of 20",\n  "severity": "high",\n  "target_ip": "203.0.113.45",\n  "target_port": null\n}')
    add_body(doc, "Outcome & Actions Taken: IP 203.0.113.45 flagged for blocking. Decision Making Agent approves block_ip after risk score calculation. Action executed via firewall executor. Admin notified.")

    doc.save(os.path.join(OUTPUT_DIR, "01_Firewall_Agent.docx"))
    print("[OK] 01_Firewall_Agent.docx created")

create_firewall()
print("DONE")
