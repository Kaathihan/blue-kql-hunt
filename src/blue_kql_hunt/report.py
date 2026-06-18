"""Markdown and JSON report rendering for hunt results."""

from __future__ import annotations

import json
from pathlib import Path

from blue_kql_hunt.models import HuntReport


def render_markdown_report(report: HuntReport) -> str:
    """Render a structured Markdown incident triage report and Responder Containment Plan."""
    lines: list[str] = [
        "# Blue KQL Hunt — Incident Triage & Containment Report",
        "",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **Events Analyzed:** {report.total_events}",
        f"- **Alerts Triggered:** {report.total_alerts}",
        f"- **Prioritized Incidents:** {report.total_incidents}",
        "",
    ]

    if not report.incidents:
        lines.extend([
            "## Summary",
            "",
            "No security incidents or alerts were detected in the analyzed log dataset.",
            "",
        ])
        return "\n".join(lines)

    lines.extend([
        "## Prioritized Incident Queue",
        "",
        "| Incident ID | Severity | Risk Score | Affected Users | Source IPs | MITRE ATT&CK |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for inc in report.incidents:
        users = ", ".join(inc.affected_users) or "N/A"
        ips = ", ".join(inc.source_ips) or "N/A"
        mitre = ", ".join(f"`{m.technique_id}`" for m in inc.mitre_techniques) or "N/A"
        lines.append(
            f"| {inc.incident_id} | **{inc.severity.value.upper()}** | {inc.risk_score}/100 "
            f"| {users} | {ips} | {mitre} |"
        )
    lines.append("")

    for inc in report.incidents:
        lines.extend([
            f"## {inc.incident_id}: {inc.title}",
            "",
            f"- **Severity:** `{inc.severity.value.upper()}` (Risk Score: **{inc.risk_score}/100**)",
            f"- **Timeline:** `{inc.first_seen or 'unknown'}` to `{inc.last_seen or 'unknown'}`",
            f"- **Affected Users:** {', '.join(f'`{u}`' for u in inc.affected_users) or 'None'}",
            f"- **Source IPs:** {', '.join(f'`{ip}`' for ip in inc.source_ips) or 'None'}",
            "",
            "### MITRE ATT&CK Mapping",
            "",
        ])
        for m in inc.mitre_techniques:
            lines.append(f"- **{m.technique_id}** — {m.technique_name} (*{m.tactic}*)")
        lines.extend([
            "",
            "### Correlated Alerts",
            "",
        ])
        for alert in inc.alerts:
            evidence_str = json.dumps(alert.evidence, ensure_ascii=False)
            lines.append(
                f"- `{alert.alert_id}` [{alert.severity.value.upper()}] "
                f"**{alert.rule_id} ({alert.rule_name})** at `{alert.timestamp}` "
                f"(UPN: `{alert.user_principal_name or 'N/A'}`, IP: `{alert.ip_address or 'N/A'}`) "
                f"— Evidence: `{evidence_str}`"
            )
        lines.extend([
            "",
            "### Responder Containment Plan",
            "",
        ])
        for step in inc.containment_plan:
            lines.append(
                f"{step.priority}. **{step.action}**  \n"
                f"   - *Target:* `{step.target}`  \n"
                f"   - *Rationale:* {step.rationale}"
            )
        lines.append("")

    return "\n".join(lines)


def render_json_report(report: HuntReport) -> str:
    """Serialize HuntReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def write_reports(
    report: HuntReport,
    md_path: Path | None = None,
    json_path: Path | None = None,
) -> None:
    """Write requested Markdown and/or JSON reports to disk."""
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(render_json_report(report), encoding="utf-8")
