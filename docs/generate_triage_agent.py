from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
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
    for run in p.runs:
        run.font.name = "Courier New"
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x2E, 0x86, 0xAB)
    p.paragraph_format.left_indent = Inches(0.4)
    return p

def title_page(doc, agent_name, subtitle, emoji):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"{emoji} ATLAS -- {agent_name}")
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

def create_triage():
    doc = Document()
    title_page(doc, "Triage Agent", "Autonomous Event Classification & Intelligent Agent Routing System", "[TRIAGE]")

    set_heading(doc, "1. Agent Identity & Mission Profile")
    add_bullet(doc, "Agent Codename: triage")
    add_bullet(doc, "Operational Domain: Cybersecurity -- Security Operations Center (SOC) Orchestration")
    add_bullet(doc, "Mission Statement: Classify every incoming security event by type and severity, then deterministically route it to the correct set of specialist agents for deep analysis.")
    add_bullet(doc, "Deployment Context: First agent invoked in the ATLAS Multi-Agent pipeline. Acts as the intelligent dispatcher -- no specialist agent runs without Triage Agent approval.")

    set_heading(doc, "2. AI Engine & Model Architecture")
    add_bullet(doc, "Primary LLM: meta/llama-3.1-8b-instruct (Nemotron Nano 8B)")
    add_bullet(doc, "Model Tier: Fast Triage -- low latency, optimised for classification tasks")
    add_bullet(doc, "Inference Endpoint: https://integrate.api.nvidia.com/v1")
    add_bullet(doc, "Framework & SDK: OpenAI-compatible Python SDK via NVIDIA NIM")
    add_bullet(doc, "Temperature: 0.1 | Max Tokens: 512")

    set_heading(doc, "3. Technology Stack & Dependencies")
    for t in ["Python 3.11+", "NVIDIA NIM API (OpenAI-compatible)", "openai>=1.0.0", "python-dotenv", "FastAPI (backend integration)", "LangGraph (orchestration layer)", "Supabase (event persistence)"]:
        add_bullet(doc, t)

    set_heading(doc, "4. Core Threat Detection Capabilities")
    add_body(doc, "Supported Event Types for Classification:")
    for v in [
        "brute_force       -> login_monitor, firewall, threat_intel",
        "port_scan         -> network_monitor, firewall, threat_intel",
        "ddos              -> network_monitor, firewall, log_analysis",
        "sql_injection     -> firewall, log_analysis, threat_intel",
        "phishing          -> phishing_detection, threat_intel, log_analysis",
        "malware           -> malware_detection, forensics, incident_response",
        "xss               -> firewall, log_analysis, threat_intel",
        "reverse_shell     -> network_monitor, malware_detection, forensics",
        "privilege_escalation -> incident_response, forensics, log_analysis",
        "insider_threat    -> login_monitor, insider_threat, log_analysis",
        "data_exfiltration -> network_monitor, insider_threat, forensics",
        "weak_password     -> password_security, login_monitor",
        "security_posture  -> password_security, firewall, log_analysis",
    ]:
        add_bullet(doc, v)
    add_body(doc, "Fallback Routing: Unknown event types default to log_analysis + threat_intel agents.")

    set_heading(doc, "5. Decision Logic & Response Thresholds")
    add_body(doc, "Classification Output Fields:")
    for r in [
        "event_type   -- normalised event category string",
        "severity     -- low | medium | high | critical",
        "confidence   -- float 0.0 to 1.0",
        "is_targeted  -- true if attack targets known open ports or users",
        "is_recurring -- true if same source IP seen in memory before",
    ]:
        add_bullet(doc, r)
    add_body(doc, "Severity Escalation: Event severity from raw event fields takes priority over LLM classification. LLM cannot downgrade a severity already set by the capture layer.")
    add_body(doc, "Agent Routing: Fully deterministic via EVENT_AGENT_MAP dictionary -- LLM output never overrides routing decisions.")

    set_heading(doc, "6. Guardrail & Safety Enforcement Layer")
    add_body(doc, "Routing Immutability: Agent selection is rule-based and cannot be manipulated by LLM hallucination.")
    add_body(doc, "Severity Floor: If the raw event already carries a severity, Triage Agent preserves it -- no downgrading.")
    add_body(doc, "Unknown Event Handling: Unrecognised event types are safely routed to log_analysis + threat_intel rather than dropped.")
    add_body(doc, "Override Prevention: Triage Agent only classifies -- it never executes actions or modifies system state.")

    set_heading(doc, "7. Event Ingestion & Structured Output Schema")
    add_body(doc, "Input Event Payload (example):")
    add_code(doc, '{\n  "type": "port_scan",\n  "severity": "medium",\n  "source_ip": "198.51.100.22",\n  "ports_scanned": 450,\n  "timestamp": "2025-01-01T02:00:00Z"\n}')
    add_body(doc, "Output JSON Response Schema:")
    add_code(doc, '{\n  "event_type": "port_scan",\n  "severity": "high",\n  "confidence": 0.92,\n  "reasoning": "450 ports scanned from external IP -- exceeds block threshold",\n  "selected_agents": ["network_monitor", "firewall", "threat_intel"],\n  "is_targeted": true,\n  "is_recurring": false\n}')

    set_heading(doc, "8. Autonomous Decision Loop")
    for s in [
        "1. Raw security event arrives from ML scoring pipeline (Isolation Forest)",
        "2. Triage Agent receives event JSON with is_anomaly=True flag",
        "3. LLM classifies event_type and severity via fast_triage() call",
        "4. EVENT_AGENT_MAP deterministically selects specialist agents",
        "5. Severity from raw event overrides LLM severity if present",
        "6. is_targeted and is_recurring flags set for downstream agents",
        "7. Selected agents list returned to LangGraph orchestrator",
        "8. LangGraph dispatches all selected agents in parallel (ThreadPoolExecutor)",
    ]:
        add_bullet(doc, s)

    set_heading(doc, "9. MITRE ATT&CK Framework Alignment")
    add_body(doc, "Mapped Tactics:")
    for t in ["Reconnaissance (TA0043)", "Initial Access (TA0001)", "Execution (TA0002)", "Collection (TA0009)"]:
        add_bullet(doc, t)
    add_body(doc, "Mapped Techniques:")
    for t in [
        "T1595 -- Active Scanning (triggers port_scan routing)",
        "T1190 -- Exploit Public-Facing Application (triggers firewall routing)",
        "T1078 -- Valid Accounts (triggers login_monitor routing)",
        "T1566 -- Phishing (triggers phishing_detection routing)",
    ]:
        add_bullet(doc, t)

    set_heading(doc, "10. ATLAS Multi-Agent Pipeline Integration")
    add_body(doc, "Position in Orchestration Flow: Entry point -- first node in the LangGraph master graph.")
    add_body(doc, "Upstream: Receives scored events from ML Anomaly Scoring layer (Isolation Forest trained on NSL-KDD dataset).")
    add_body(doc, "Downstream: Dispatches selected specialist agents in parallel. All specialist results are then consumed by the Decision Making Agent.")
    add_body(doc, "Memory Integration: Checks ATLAS memory for repeat offender IPs and escalates severity accordingly.")

    set_heading(doc, "11. Live Demo & Access")
    add_bullet(doc, "Live Demo URL: http://localhost:5173/agents/login_monitor")
    add_bullet(doc, "Navigate to: ATLAS Dashboard -> Agent Fleet -> Login Monitor (Triage is internal -- visible via Decision Log)")
    add_bullet(doc, "Tabs Available: Actions | Incidents | Activity Log")

    set_heading(doc, "12. Sample Threat Scenario")
    add_body(doc, "Sample Input Event:")
    add_code(doc, '{\n  "type": "malware",\n  "severity": "critical",\n  "source_ip": "203.0.113.99",\n  "process": "powershell.exe",\n  "cmdline": "powershell -EncodedCommand <base64>",\n  "timestamp": "2025-01-01T01:30:00Z"\n}')
    add_body(doc, "Expected Triage Output:")
    add_code(doc, '{\n  "event_type": "malware",\n  "severity": "critical",\n  "confidence": 0.95,\n  "reasoning": "Encoded PowerShell command detected -- fileless malware indicator",\n  "selected_agents": ["malware_detection", "forensics", "incident_response"],\n  "is_targeted": true,\n  "is_recurring": false\n}')
    add_body(doc, "Outcome: malware_detection, forensics, and incident_response agents dispatched in parallel. Decision Making Agent synthesises all findings into final risk score and action plan.")

    doc.save(os.path.join(OUTPUT_DIR, "02_Triage_Agent.docx"))
    print("[OK] 02_Triage_Agent.docx created")

create_triage()
print("DONE")
