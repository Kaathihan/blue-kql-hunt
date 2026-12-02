# blue-kql-hunt

[![CI](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/blue-kql-hunt/actions/workflows/codeql.yml)

`blue-kql-hunt` is a zero-dependency Python 3.11+ CLI for hunting Microsoft 365, Entra ID, and Defender XDR / Sentinel telemetry. When you only have raw JSON log exports or a read-only Microsoft Graph token without a SIEM workspace, it runs detection rules, groups related alerts by user and IP into prioritized incidents, maps findings to MITRE ATT&CK, and writes containment checklists.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.svg">
  <img alt="blue-kql-hunt animated terminal demo" src="assets/demo-light.svg" width="100%">
</picture>

## What it checks

- BEC malicious inbox rules and external forwarding (`T1114.003`, `T1564.008`)
- AiTM phishing, token theft, and session replay (`T1557`, `T1539`)
- Impossible travel sign-in anomalies (`T1078.004`)
- Malicious OAuth application consent grants (`T1550.001`, `T1098.003`)
- MFA and security info tampering (`T1556.006`)
- Custom JSON or YAML rules evaluated with a ReDoS-safe matcher (bounded pattern length, no nested quantifiers or backreferences)

## Setup

Requires Python 3.11 or newer. No external runtime dependencies.

macOS / Linux:

```bash
git clone https://github.com/Kaathihan/blue-kql-hunt.git && cd blue-kql-hunt
python3 -m venv .venv && .venv/bin/pip install -e .
```

Windows (PowerShell):

```powershell
git clone https://github.com/Kaathihan/blue-kql-hunt.git; cd blue-kql-hunt
python -m venv .venv; .venv\Scripts\pip install -e .
```

## Usage

```bash
# Generate sample telemetry and rules
.venv/bin/blue-kql-hunt init-sample --out-dir ./sample

# Hunt offline logs and write Markdown + JSON reports
.venv/bin/blue-kql-hunt hunt --logs ./sample/logs.json --md report.md --json report.json

# Filter by minimum severity with custom YAML/JSON rules
.venv/bin/blue-kql-hunt hunt --logs ./sample/logs.json --rules ./sample/rules.yaml --min-severity high --md report.md

# Optional: pull live read-only /auditLogs/signIns and /auditLogs/directoryAudits
export GRAPH_TOKEN="<read-only-entra-audit-bearer-token>"
.venv/bin/blue-kql-hunt fetch-graph --out ./live-logs.json --top 100
.venv/bin/blue-kql-hunt hunt --logs ./live-logs.json --md live-report.md
```

Runnable examples: [examples/demo.sh](examples/demo.sh), [examples/demo.ps1](examples/demo.ps1), and [examples/sample-hunt-report.md](examples/sample-hunt-report.md).

## Architecture

```mermaid
flowchart LR
    A["Offline JSON Logs<br/>(Sentinel / Defender XDR)"] --> C["Rule Engine<br/>(ReDoS-Safe Regex + Analytics)"]
    B["Live Read-Only Graph API<br/>(GRAPH_TOKEN)"] --> C
    C -->|"Alerts"| D["Incident Correlator<br/>(UPN / IP Union-Find)"]
    D -->|"MITRE ATT&CK + Risk Score"| E["Responder Containment Plan<br/>(Markdown / JSON Reports)"]
```

## Tests

18 tests pass:

```bash
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -v
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, token handling, and vulnerability reporting.
