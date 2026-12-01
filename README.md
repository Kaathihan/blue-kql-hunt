# blue-kql-hunt

[![CI](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/codeql.yml)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img alt="blue-kql-hunt preview" src="assets/hero-light.svg" width="100%">
</picture>

**Blue Team Microsoft Sentinel / Defender XDR Detection & Incident Triage Workbench**

`blue-kql-hunt` is a zero-dependency, stdlib-only Python CLI workbench for hunting Microsoft 365, Entra ID, and Defender XDR / Sentinel telemetry. It evaluates declarative and analytic detection rules, correlates related alerts into prioritized incidents by identity and network entity, maps findings to MITRE ATT&CK, and generates actionable Responder Containment Plans.

## Why It Exists

SOC analysts and MSP incident responders often receive raw Entra ID / M365 JSON exports during Business Email Compromise (BEC) or Adversary-in-the-Middle (AiTM) investigations without immediate access to a full SIEM workspace. **blue-kql-hunt** turns raw telemetry—offline JSON exports or live read-only Microsoft Graph audit logs—into correlated, MITRE-mapped incidents and prioritized containment checklists in seconds, using only the Python standard library.

## Architecture

```mermaid
flowchart LR
    A["Offline JSON Logs<br/>(Sentinel / Defender XDR)"] --> C["Rule Engine<br/>(ReDoS-Safe Regex + Analytics)"]
    B["Live Read-Only Graph API<br/>(GRAPH_TOKEN)"] --> C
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

Requires Python 3.11 or newer.

### Linux / macOS

```bash
git clone https://github.com/Kaathihan/blue-kql-hunt.git && cd blue-kql-hunt
python3 -m venv .venv
.venv/bin/pip install -e .
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Kaathihan/blue-kql-hunt.git; cd blue-kql-hunt
python -m venv .venv
.venv\Scripts\pip install -e .
```

## Quickstart & Usage

### 1. Generate Sample Telemetry & Rules

```bash
.venv/bin/blue-kql-hunt init-sample --out-dir ./sample
```

### 2. Hunt & Generate Triage Reports

```bash
.venv/bin/blue-kql-hunt hunt --logs ./sample/logs.json --md report.md --json report.json
```

You can also supply custom JSON or YAML detection rules and filter by minimum severity:

```bash
.venv/bin/blue-kql-hunt hunt --logs ./sample/logs.json --rules ./sample/rules.yaml --min-severity high --md report.md
```

### 3. Fetch Live Read-Only Entra ID Logs (Optional)

```bash
export GRAPH_TOKEN="<read-only-entra-audit-bearer-token>"
.venv/bin/blue-kql-hunt fetch-graph --out ./live-logs.json --top 100
.venv/bin/blue-kql-hunt hunt --logs ./live-logs.json --md live-report.md
```

### Sample CLI Output

```text
$ .venv/bin/blue-kql-hunt init-sample --out-dir ./sample
Generated sample bundle in ./sample:
  - logs: ./sample/logs.json
  - rules_json: ./sample/rules.json
  - rules_yaml: ./sample/rules.yaml

$ .venv/bin/blue-kql-hunt hunt --logs ./sample/logs.json --md report.md --json report.json
Hunt complete: 8 events analyzed, 5 alerts, 3 prioritized incidents.
  [CRITICAL] INC-0001 (Risk 100/100) alice.chen@contoso.com: AiTM Phishing / Token Theft & Session Replay, AiTM Phishing / Token Theft & Session Replay (Session Replay) (+1 more) [T1114.003, T1539, T1557, T1564.008]
  [CRITICAL] INC-0002 (Risk 100/100) carol.diaz@contoso.com: Malicious OAuth Application Consent Grant [T1098.003, T1550.001]
  [HIGH] INC-0003 (Risk 75/100) bob.martin@contoso.com: Impossible Travel Sign-In Anomaly [T1078.004]
Markdown report written to: report.md
JSON report written to: report.json
```

## Animated Terminal Demo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="blue-kql-hunt animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## Runnable Examples

- **Bash (Linux / macOS)**: [`examples/demo.sh`](examples/demo.sh) — generates sample telemetry in `/tmp/blue-kql-hunt-demo` and runs `hunt`
- **PowerShell (Windows)**: [`examples/demo.ps1`](examples/demo.ps1) — generates sample telemetry in `$env:TEMP\blue-kql-hunt-demo` and runs `hunt`
- **Sample Output Report**: [`examples/sample-hunt-report.md`](examples/sample-hunt-report.md) — real Markdown triage & Responder Containment Plan generated from the sample bundle

## Field Use Cases

### 1. Rapid BEC & AiTM Triage from Offline M365 Exports
- **Scenario**: An executive reports suspicious sent emails after clicking a phishing link, and the MSP/SOC only has raw Entra ID sign-in and Unified Audit Log JSON exports without a SIEM workspace.
- **Command**:
  ```bash
  .venv/bin/blue-kql-hunt hunt --logs ./incident-logs.json --md containment-plan.md --json triage.json
  ```
- **Outcome**: Correlates the AiTM session replay (`T1557`, `T1539`) and hidden inbox forwarding rule (`T1114.003`, `T1564.008`) into a single `CRITICAL` incident (`INC-0001`) with a prioritized Responder Containment Plan.

### 2. Live Read-Only Entra ID Sweep During Active Incident Response
- **Scenario**: Responders need to check the last 100 sign-in and directory audit events for illicit OAuth consent grants or MFA tampering using a scoped read-only Microsoft Graph token.
- **Command**:
  ```bash
  export GRAPH_TOKEN="<read-only-entra-audit-bearer-token>"
  .venv/bin/blue-kql-hunt fetch-graph --out ./live-logs.json --top 100
  .venv/bin/blue-kql-hunt hunt --logs ./live-logs.json --min-severity high --md live-triage.md
  ```
- **Outcome**: Pulls live `/auditLogs/signIns` and `/auditLogs/directoryAudits` without touching disk with credentials, surfacing high-risk OAuth grants (`T1550.001`) and security info changes (`T1556.006`).

### 3. Custom YAML Rule Hunting for MSP Tenant Audits
- **Scenario**: A Blue Team analyst wants to apply organization-specific YAML detection rules across archived Defender XDR / Sentinel JSON exports.
- **Command**:
  ```bash
  .venv/bin/blue-kql-hunt hunt --logs ./archive-logs.json --rules ./custom-rules.yaml --md audit-report.md
  ```
- **Outcome**: Evaluates ReDoS-safe custom rules alongside built-in analytics and outputs an executive-ready Markdown report with MITRE ATT&CK technique mappings.

## Testing

Install development dependencies and run the test suite:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

Please review [SECURITY.md](SECURITY.md) for the threat model, secret handling guarantees, OWASP/SLSA/CIS controls, and vulnerability reporting instructions.
