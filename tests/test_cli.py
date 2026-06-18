"""End-to-end CLI tests for blue-kql-hunt."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blue_kql_hunt.cli import main


def test_cli_init_sample_and_hunt(tmp_path: Path) -> None:
    sample_dir = tmp_path / "sample"
    rc_init = main(["init-sample", "--out-dir", str(sample_dir)])
    assert rc_init == 0
    assert (sample_dir / "logs.json").is_file()
    assert (sample_dir / "rules.json").is_file()
    assert (sample_dir / "rules.yaml").is_file()

    md_out = tmp_path / "report.md"
    json_out = tmp_path / "report.json"
    rc_hunt = main(
        [
            "hunt",
            "--logs",
            str(sample_dir / "logs.json"),
            "--md",
            str(md_out),
            "--json",
            str(json_out),
        ]
    )
    assert rc_hunt == 0
    assert md_out.is_file()
    assert json_out.is_file()

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["total_events"] == 8
    assert data["total_incidents"] == 3


def test_cli_hunt_with_custom_yaml_rules(tmp_path: Path) -> None:
    sample_dir = tmp_path / "sample"
    main(["init-sample", "--out-dir", str(sample_dir)])
    rc_hunt = main(
        [
            "hunt",
            "--logs",
            str(sample_dir / "logs.json"),
            "--rules",
            str(sample_dir / "rules.yaml"),
            "--min-severity",
            "critical",
        ]
    )
    assert rc_hunt == 0


def test_cli_fetch_graph_fails_closed_without_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GRAPH_TOKEN", raising=False)
    out_file = tmp_path / "graph_logs.json"
    rc = main(["fetch-graph", "--out", str(out_file)])
    assert rc == 1
    assert not out_file.exists()
