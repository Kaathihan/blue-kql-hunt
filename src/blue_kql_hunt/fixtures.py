"""Realistic sample M365 / Entra ID / Sentinel fixtures and detection rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from blue_kql_hunt.rules import builtin_rules


def generate_sample_logs() -> list[dict[str, Any]]:
    """Return realistic M365 BEC, AiTM, impossible-travel, OAuth consent, and benign logs."""
    return [
        # 1. AiTM Phishing + Session Replay (alice.chen@contoso.com)
        {
            "id": "evt-aitm-001",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T09:12:10Z",
            "userPrincipalName": "alice.chen@contoso.com",
            "ipAddress": "185.220.101.45",
            "sessionId": "sess-aitm-9981",
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "appDisplayName": "Microsoft Office 365",
            "riskDetail": "anonymizedIPAddress",
            "conditionalAccessStatus": "success",
            "location": {
                "city": "Frankfurt",
                "countryOrRegion": "DE",
                "geoCoordinates": {"latitude": 50.1109, "longitude": 8.6821},
            },
        },
        {
            "id": "evt-aitm-002",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T09:14:02Z",
            "userPrincipalName": "alice.chen@contoso.com",
            "ipAddress": "45.133.1.92",
            "sessionId": "sess-aitm-9981",
            "userAgent": "python-requests/2.31.0",
            "appDisplayName": "Exchange Online",
            "riskDetail": "none",
            "conditionalAccessStatus": "success",
            "location": {
                "city": "Amsterdam",
                "countryOrRegion": "NL",
                "geoCoordinates": {"latitude": 52.3676, "longitude": 4.9041},
            },
        },
        # 2. BEC Inbox Rule created by compromised alice.chen@contoso.com from replay IP
        {
            "id": "evt-bec-003",
            "logSource": "OfficeActivity",
            "createdDateTime": "2026-11-30T09:16:40Z",
            "userPrincipalName": "alice.chen@contoso.com",
            "ipAddress": "45.133.1.92",
            "operation": "New-InboxRule",
            "parameters": {
                "Name": "Archive Invoices",
                "SubjectContainsWords": "invoice;wire;payment",
                "MarkAsRead": True,
                "MoveToFolder": "RSS Subscriptions",
                "ForwardTo": "billing-audit@external-attacker.example",
            },
        },
        # 3. Impossible Travel (bob.martin@contoso.com: New York -> Moscow in 25 mins)
        {
            "id": "evt-travel-004",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T11:00:00Z",
            "userPrincipalName": "bob.martin@contoso.com",
            "ipAddress": "198.51.100.24",
            "sessionId": "sess-bob-101",
            "appDisplayName": "Microsoft Teams",
            "riskDetail": "none",
            "location": {
                "city": "New York",
                "countryOrRegion": "US",
                "geoCoordinates": {"latitude": 40.7128, "longitude": -74.0060},
            },
        },
        {
            "id": "evt-travel-005",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T11:25:00Z",
            "userPrincipalName": "bob.martin@contoso.com",
            "ipAddress": "91.108.56.110",
            "sessionId": "sess-bob-202",
            "appDisplayName": "Microsoft Azure Portal",
            "riskDetail": "none",
            "location": {
                "city": "Moscow",
                "countryOrRegion": "RU",
                "geoCoordinates": {"latitude": 55.7558, "longitude": 37.6173},
            },
        },
        # 4. Malicious OAuth Consent Grant (carol.diaz@contoso.com)
        {
            "id": "evt-oauth-006",
            "logSource": "DirectoryAudits",
            "activityDateTime": "2026-11-30T13:05:11Z",
            "activityDisplayName": "Consent to application",
            "initiatedBy": {
                "user": {
                    "userPrincipalName": "carol.diaz@contoso.com",
                    "ipAddress": "203.0.113.77",
                }
            },
            "targetResources": [
                {
                    "displayName": "DocuSign-Viewer-Sync",
                    "type": "ServicePrincipal",
                }
            ],
            "grantedPermissions": ["Mail.ReadWrite", "Files.ReadWrite.All", "offline_access"],
        },
        # 5. Benign baseline traffic (should NOT trigger alerts)
        {
            "id": "evt-benign-007",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T08:30:00Z",
            "userPrincipalName": "david.kim@contoso.com",
            "ipAddress": "192.0.2.15",
            "sessionId": "sess-david-001",
            "appDisplayName": "Microsoft Outlook",
            "riskDetail": "none",
            "location": {
                "city": "Toronto",
                "countryOrRegion": "CA",
                "geoCoordinates": {"latitude": 43.6532, "longitude": -79.3832},
            },
        },
        {
            "id": "evt-benign-008",
            "logSource": "SignInLogs",
            "createdDateTime": "2026-11-30T10:45:00Z",
            "userPrincipalName": "david.kim@contoso.com",
            "ipAddress": "192.0.2.15",
            "sessionId": "sess-david-001",
            "appDisplayName": "Microsoft SharePoint",
            "riskDetail": "none",
            "location": {
                "city": "Toronto",
                "countryOrRegion": "CA",
                "geoCoordinates": {"latitude": 43.6532, "longitude": -79.3832},
            },
        },
    ]


def _rules_to_yaml(rules_dicts: list[dict[str, Any]]) -> str:
    lines = ["rules:"]
    for rule in rules_dicts:
        lines.append(f"  - rule_id: {json.dumps(rule['rule_id'])}")
        lines.append(f"    name: {json.dumps(rule['name'])}")
        lines.append(f"    description: {json.dumps(rule['description'])}")
        lines.append(f"    severity: {json.dumps(rule['severity'])}")
        lines.append(f"    analytic_type: {json.dumps(rule['analytic_type'])}")
        lines.append(f"    enabled: {'true' if rule['enabled'] else 'false'}")
        lines.append("    log_sources:")
        for src in rule.get("log_sources", []):
            lines.append(f"      - {json.dumps(src)}")
        lines.append("    mitre:")
        for m in rule.get("mitre", []):
            lines.append(f"      - technique_id: {json.dumps(m['technique_id'])}")
            lines.append(f"        technique_name: {json.dumps(m['technique_name'])}")
            lines.append(f"        tactic: {json.dumps(m['tactic'])}")
        if rule.get("field_patterns"):
            lines.append("    field_patterns:")
            for k, v in rule["field_patterns"].items():
                lines.append(f"      {k}: {json.dumps(v)}")
        lines.append("    containment_actions:")
        for action in rule.get("containment_actions", []):
            lines.append(f"      - {json.dumps(action)}")
    return "\n".join(lines) + "\n"


def write_sample_bundle(out_dir: Path) -> dict[str, Path]:
    """Write sample logs.json, rules.json, and rules.yaml into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    logs_path = out_dir / "logs.json"
    rules_json_path = out_dir / "rules.json"
    rules_yaml_path = out_dir / "rules.yaml"

    logs = generate_sample_logs()
    rules_dicts = [r.to_dict() for r in builtin_rules()]

    logs_path.write_text(json.dumps(logs, indent=2) + "\n", encoding="utf-8")
    rules_json_path.write_text(
        json.dumps({"rules": rules_dicts}, indent=2) + "\n",
        encoding="utf-8",
    )
    rules_yaml_path.write_text(_rules_to_yaml(rules_dicts), encoding="utf-8")

    return {
        "logs": logs_path,
        "rules_json": rules_json_path,
        "rules_yaml": rules_yaml_path,
    }
