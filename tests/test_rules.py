"""Tests for detection rules, analytic detections, and ReDoS-safe regex guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from blue_kql_hunt.fixtures import generate_sample_logs, write_sample_bundle
from blue_kql_hunt.models import Severity
from blue_kql_hunt.rules import (
    MAX_FIELD_LENGTH,
    MAX_REGEX_LENGTH,
    RuleEngine,
    UnsafeRegexError,
    load_rules_from_file,
    safe_regex_search,
    validate_safe_regex,
)


def test_sample_logs_trigger_expected_detections_without_benign_false_positives() -> None:
    logs = generate_sample_logs()
    engine = RuleEngine()
    alerts = engine.evaluate(logs)

    rule_ids = {a.rule_id for a in alerts}
    assert {"BKH-001", "BKH-002", "BKH-003", "BKH-004"} <= rule_ids

    # david.kim@contoso.com is benign baseline traffic
    assert all(a.user_principal_name != "david.kim@contoso.com" for a in alerts)


def test_bec_inbox_rule_detection() -> None:
    events = [
        {
            "id": "bec-1",
            "logSource": "OfficeActivity",
            "createdDateTime": "2026-12-01T10:00:00Z",
            "userPrincipalName": "finance@contoso.com",
            "ipAddress": "198.51.100.88",
            "operation": "New-InboxRule",
            "parameters": {"ForwardTo": "attacker@evil.example", "DeleteMessage": True},
        }
    ]
    alerts = RuleEngine().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "BKH-001"
    assert alerts[0].severity == Severity.HIGH
    assert any(m.technique_id == "T1114.003" for m in alerts[0].mitre)


def test_malicious_oauth_consent_detection() -> None:
    events = [
        {
            "id": "oauth-1",
            "logSource": "DirectoryAudits",
            "activityDateTime": "2026-12-01T10:05:00Z",
            "activityDisplayName": "Consent to application",
            "initiatedBy": {
                "user": {
                    "userPrincipalName": "exec@contoso.com",
                    "ipAddress": "203.0.113.10",
                }
            },
            "grantedPermissions": ["Mail.ReadWrite", "offline_access"],
        }
    ]
    alerts = RuleEngine().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "BKH-004"
    assert alerts[0].severity == Severity.CRITICAL
    assert alerts[0].user_principal_name == "exec@contoso.com"
    assert alerts[0].ip_address == "203.0.113.10"


def test_mfa_tampering_detection() -> None:
    events = [
        {
            "id": "mfa-1",
            "logSource": "DirectoryAudits",
            "activityDateTime": "2026-12-01T10:15:00Z",
            "activityDisplayName": "Disable Strong Authentication",
            "userPrincipalName": "admin@contoso.com",
            "ipAddress": "203.0.113.99",
        }
    ]
    alerts = RuleEngine().evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "BKH-005"


def test_redos_nested_quantifier_rejected() -> None:
    with pytest.raises(UnsafeRegexError):
        validate_safe_regex(r"(a+)+$")

    with pytest.raises(UnsafeRegexError):
        validate_safe_regex(r"([a-z]*)*")

    with pytest.raises(UnsafeRegexError):
        validate_safe_regex(r"(foo)\1+")


def test_redos_oversized_pattern_rejected() -> None:
    long_pattern = "a" * (MAX_REGEX_LENGTH + 1)
    with pytest.raises(UnsafeRegexError):
        validate_safe_regex(long_pattern)


def test_safe_regex_bounds_input_length() -> None:
    compiled = validate_safe_regex(r"needle")
    # Place needle beyond MAX_FIELD_LENGTH; bounded search must not scan past cap
    haystack = ("x" * (MAX_FIELD_LENGTH + 50)) + "needle"
    assert safe_regex_search(compiled, haystack) is None
    assert safe_regex_search(compiled, "prefix needle suffix") is not None


def test_load_custom_rules_json_and_yaml(tmp_path: Path) -> None:
    paths = write_sample_bundle(tmp_path)
    json_rules = load_rules_from_file(paths["rules_json"])
    yaml_rules = load_rules_from_file(paths["rules_yaml"])

    assert len(json_rules) == 5
    assert len(yaml_rules) == 5
    assert [r.rule_id for r in json_rules] == [r.rule_id for r in yaml_rules]
