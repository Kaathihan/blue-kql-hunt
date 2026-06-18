# blue-kql-hunt

**Blue Team Microsoft Sentinel / Defender XDR Detection & Incident Triage Workbench**

`blue-kql-hunt` is a zero-dependency, stdlib-only Python CLI workbench for hunting Microsoft 365, Entra ID, and Defender XDR / Sentinel telemetry. It evaluates declarative and analytic detection rules, correlates related alerts into prioritized incidents by identity and network entity, maps findings to MITRE ATT&CK, and generates actionable Responder Containment Plans.

## Architecture

```mermaid
flowchart LR
    A["Offline JSON Logs<br/>(Sentinel / Defender XDR)"] --> C["Rule Engine<br/>(ReDoS-Safe Regex + Analytics)"]
    B["Live Read-Only Graph API<br/>(GRAPH_TOKEN / LOG_ANALYTICS_TOKEN)"] --> C
    C -->|"Alerts"| D["Incident Correlator<br/>(UPN / IP Union-Find)"]
    D -->|"MITRE ATT&CK + Risk Score"| E["Responder Containment Plan<br/>(Markdown / JSON Reports)"]
```

## Features

- **Zero Runtime Dependencies**: Built entirely on the Python 3.11+ standard library (`json`, `urllib.request`, `re`, `datetime`, `argparse`).
- **Built-in Blue Team Detections**:
  - **BEC Malicious Inbox Rules & Forwarding** (`T1114.003`, `T1564.008`)
  - **AiTM Phishing / Token Theft & Session Replay** (`T1557`, `T1539`)
  - **Impossible Travel Sign-In Anomaly** (`T1078.004`)
  - **Malicious OAuth Application Consent Grants** (`T1550.001`, `T1098.003`)
  - **MFA / Security Info Tampering** (`T1556.006`)
- **Incident Correlation**: Automatically groups multi-stage alerts sharing `userPrincipalName` or `ipAddress` into prioritized incidents with escalated risk scoring.
- **Read-Only Live Graph Connector**: Optionally pulls `/auditLogs/signIns` and `/auditLogs/directoryAudits` using `GRAPH_TOKEN` (fails closed if missing; never logs or persists tokens).
- **ReDoS-Safe Rule Engine**: Enforces pattern length bounds, rejects nested quantifiers/backreferences, and bounds input field scanning.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

### 1. Generate Sample Telemetry & Rules

```bash
blue-kql-hunt init-sample --out-dir ./sample
```

### 2. Hunt & Generate Triage Reports

```bash
blue-kql-hunt hunt --logs ./sample/logs.json --md report.md --json report.json
```

You can also supply custom JSON or YAML detection rules:

```bash
blue-kql-hunt hunt --logs ./sample/logs.json --rules ./sample/rules.yaml --md report.md
```

### 3. Fetch Live Read-Only Entra ID Logs (Optional)

```bash
export GRAPH_TOKEN="<read-only-entra-audit-bearer-token>"
blue-kql-hunt fetch-graph --out ./live-logs.json --top 100
blue-kql-hunt hunt --logs ./live-logs.json --md live-report.md
```

## Security

Please review [SECURITY.md](SECURITY.md) for the threat model, secret handling guarantees, OWASP/SLSA/CIS controls, and vulnerability reporting instructions.
