"""Command-line interface for blue-kql-hunt."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from blue_kql_hunt import __version__
from blue_kql_hunt.correlator import correlate_alerts
from blue_kql_hunt.fixtures import write_sample_bundle
from blue_kql_hunt.graph_connector import GraphConnectorError, fetch_graph_logs
from blue_kql_hunt.models import HuntReport, Severity
from blue_kql_hunt.report import write_reports
from blue_kql_hunt.rules import RuleEngine, UnsafeRegexError, load_rules_from_file


def _load_events(logs_path: Path) -> list[dict[str, Any]]:
    raw = json.loads(logs_path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        for key in ("value", "events", "records", "logs"):
            val = raw.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
    raise ValueError("Logs JSON must be a list of event objects or contain a 'value'/'events' list.")


def _cmd_init_sample(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    paths = write_sample_bundle(out_dir)
    print(f"Generated sample bundle in {out_dir}:")
    for label, path in paths.items():
        print(f"  - {label}: {path}")
    return 0


def _cmd_hunt(args: argparse.Namespace) -> int:
    logs_path = Path(args.logs)
    if not logs_path.is_file():
        print(f"Error: logs file not found: {logs_path}", file=sys.stderr)
        return 1

    try:
        events = _load_events(logs_path)
        rules = load_rules_from_file(Path(args.rules)) if args.rules else None
        engine = RuleEngine(rules=rules)
        min_sev = Severity.from_str(args.min_severity)
    except (ValueError, UnsafeRegexError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    alerts = engine.evaluate(events, min_severity=min_sev)
    incidents, uncorrelated = correlate_alerts(alerts)
    report = HuntReport(
        generated_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        total_events=len(events),
        total_alerts=len(alerts),
        total_incidents=len(incidents),
        incidents=incidents,
        uncorrelated_alerts=uncorrelated,
    )

    md_path = Path(args.md) if args.md else None
    json_path = Path(args.json) if args.json else None
    write_reports(report, md_path=md_path, json_path=json_path)

    print(
        f"Hunt complete: {report.total_events} events analyzed, "
        f"{report.total_alerts} alerts, {report.total_incidents} prioritized incidents."
    )
    for inc in report.incidents:
        techniques = ", ".join(m.technique_id for m in inc.mitre_techniques)
        print(
            f"  [{inc.severity.value.upper()}] {inc.incident_id} "
            f"(Risk {inc.risk_score}/100) {inc.title} [{techniques}]"
        )
    if md_path:
        print(f"Markdown report written to: {md_path}")
    if json_path:
        print(f"JSON report written to: {json_path}")
    return 0


def _cmd_fetch_graph(args: argparse.Namespace) -> int:
    try:
        events = fetch_graph_logs(
            top=args.top,
            include_sign_ins=not args.skip_sign_ins,
            include_directory_audits=not args.skip_directory_audits,
        )
    except (GraphConnectorError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
    print(f"Fetched {len(events)} read-only Graph audit events to {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blue-kql-hunt",
        description="Blue Team Microsoft Sentinel / Defender XDR Detection & Incident Triage Workbench",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser(
        "init-sample",
        help="Generate realistic M365 BEC, AiTM, impossible-travel, and OAuth consent sample logs & rules.",
    )
    p_init.add_argument("--out-dir", default="./sample", help="Output directory (default: ./sample)")
    p_init.set_defaults(func=_cmd_init_sample)

    p_hunt = subparsers.add_parser(
        "hunt",
        help="Evaluate detection rules, correlate alerts into incidents, and output containment plans.",
    )
    p_hunt.add_argument("--logs", required=True, help="Path to JSON log file")
    p_hunt.add_argument("--rules", default=None, help="Optional path to custom JSON/YAML rules file")
    p_hunt.add_argument("--md", default=None, help="Optional output path for Markdown report")
    p_hunt.add_argument("--json", default=None, help="Optional output path for JSON report")
    p_hunt.add_argument(
        "--min-severity",
        default="low",
        choices=["low", "medium", "high", "critical"],
        help="Minimum alert severity to include (default: low)",
    )
    p_hunt.set_defaults(func=_cmd_hunt)

    p_graph = subparsers.add_parser(
        "fetch-graph",
        help="Fetch live read-only Entra ID sign-in and directory audit logs using GRAPH_TOKEN env var.",
    )
    p_graph.add_argument("--out", required=True, help="Output JSON file path")
    p_graph.add_argument("--top", type=int, default=100, help="Page size (1-1000, default: 100)")
    p_graph.add_argument("--skip-sign-ins", action="store_true", help="Skip /auditLogs/signIns")
    p_graph.add_argument(
        "--skip-directory-audits", action="store_true", help="Skip /auditLogs/directoryAudits"
    )
    p_graph.set_defaults(func=_cmd_fetch_graph)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
