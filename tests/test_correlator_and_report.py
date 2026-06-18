"""Tests for incident correlation, MITRE mapping, and report rendering."""

from __future__ import annotations

import json
from pathlib import Path

from blue_kql_hunt.correlator import correlate_alerts
from blue_kql_hunt.fixtures import generate_sample_logs
from blue_kql_hunt.models import HuntReport, Severity
from blue_kql_hunt.report import render_json_report, render_markdown_report, write_reports
from blue_kql_hunt.rules import RuleEngine


def test_correlation_groups_aitm_and_bec_for_alice_into_single_critical_incident() -> None:
    logs = generate_sample_logs()
    alerts = RuleEngine().evaluate(logs)
    incidents, uncorrelated = correlate_alerts(alerts)

    assert uncorrelated == []
    assert len(incidents) == 3  # alice (AiTM+BEC), carol (OAuth), bob (Impossible Travel)

    alice_inc = next(inc for inc in incidents if "alice.chen@contoso.com" in inc.affected_users)
    assert alice_inc.severity == Severity.CRITICAL
    assert alice_inc.risk_score >= 95
    assert {"185.220.101.45", "45.133.1.92"} == set(alice_inc.source_ips)
    mitre_ids = {m.technique_id for m in alice_inc.mitre_techniques}
    assert {"T1114.003", "T1557", "T1539"} <= mitre_ids
    assert len(alice_inc.containment_plan) >= 3


def test_incidents_sorted_by_severity_and_risk_score() -> None:
    logs = generate_sample_logs()
    alerts = RuleEngine().evaluate(logs)
    incidents, _ = correlate_alerts(alerts)

    ranks = [inc.severity.rank for inc in incidents]
    assert ranks == sorted(ranks, reverse=True)


def test_report_markdown_and_json_outputs(tmp_path: Path) -> None:
    logs = generate_sample_logs()
    alerts = RuleEngine().evaluate(logs)
    incidents, uncorrelated = correlate_alerts(alerts)
    report = HuntReport(
        generated_at="2026-12-01T12:00:00Z",
        total_events=len(logs),
        total_alerts=len(alerts),
        total_incidents=len(incidents),
        incidents=incidents,
        uncorrelated_alerts=uncorrelated,
    )

    md_text = render_markdown_report(report)
    assert "# Blue KQL Hunt" in md_text
    assert "Responder Containment Plan" in md_text
    assert "T1557" in md_text

    json_text = render_json_report(report)
    parsed = json.loads(json_text)
    assert parsed["total_incidents"] == 3
    assert parsed["incidents"][0]["incident_id"] == "INC-0001"

    md_file = tmp_path / "out" / "report.md"
    json_file = tmp_path / "out" / "report.json"
    write_reports(report, md_path=md_file, json_path=json_file)
    assert md_file.is_file()
    assert json_file.is_file()
