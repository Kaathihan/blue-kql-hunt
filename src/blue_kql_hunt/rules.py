"""Detection rule engine with ReDoS-safe bounded regex evaluation."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blue_kql_hunt.models import Alert, DetectionRule, MitreMapping, Severity

MAX_REGEX_LENGTH = 256
MAX_FIELD_LENGTH = 4096

# Static guard against catastrophic backtracking constructs in user-supplied regexes.
_NESTED_QUANTIFIER_RE = re.compile(
    r"\([^()]*[+*][^()]*\)[+*{]"
    r"|\([^()]*\{[0-9]+,[0-9]*\}[^()]*\)[+*{]"
    r"|\\[1-9]"
)


class UnsafeRegexError(ValueError):
    """Raised when a regex pattern violates ReDoS safety bounds."""


def validate_safe_regex(pattern: str) -> re.Pattern[str]:
    """Validate and compile a regex with strict length and backtracking guards."""
    if not isinstance(pattern, str) or not pattern:
        raise UnsafeRegexError("Regex pattern must be a non-empty string.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise UnsafeRegexError(
            f"Regex pattern exceeds maximum length of {MAX_REGEX_LENGTH} characters."
        )
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise UnsafeRegexError(
            "Regex pattern rejected due to potential catastrophic backtracking (nested quantifier or backreference)."
        )
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise UnsafeRegexError(f"Invalid regex pattern: {exc}") from exc


def safe_regex_search(compiled: re.Pattern[str], value: str) -> re.Match[str] | None:
    """Execute regex search against a length-bounded string."""
    bounded = value[:MAX_FIELD_LENGTH]
    return compiled.search(bounded)


def _parse_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two coordinates."""
    radius_km = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return radius_km * c


def extract_nested(event: dict[str, Any], dotted_key: str) -> Any:
    """Safely traverse a dotted key path in a dictionary."""
    current: Any = event
    for part in dotted_key.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _flatten_to_text(value: Any) -> str:
    """Convert scalar, list, or dict values into a bounded searchable string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:MAX_FIELD_LENGTH]
    if isinstance(value, (int, float, bool)):
        return str(value)
    try:
        serialized = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except TypeError:
        serialized = str(value)
    return serialized[:MAX_FIELD_LENGTH]


def normalize_event_fields(event: dict[str, Any]) -> dict[str, str]:
    """Extract canonical identity, network, and source fields from heterogeneous M365 logs."""
    upn = (
        extract_nested(event, "userPrincipalName")
        or extract_nested(event, "UserId")
        or extract_nested(event, "initiatedBy.user.userPrincipalName")
        or extract_nested(event, "targetResources.0.userPrincipalName")
        or ""
    )
    if not upn:
        targets = event.get("targetResources")
        if isinstance(targets, list) and targets and isinstance(targets[0], dict):
            upn = str(targets[0].get("userPrincipalName") or targets[0].get("displayName") or "")

    ip_addr = (
        extract_nested(event, "ipAddress")
        or extract_nested(event, "ClientIP")
        or extract_nested(event, "initiatedBy.user.ipAddress")
        or extract_nested(event, "location.ipAddress")
        or ""
    )
    timestamp = (
        extract_nested(event, "createdDateTime")
        or extract_nested(event, "activityDateTime")
        or extract_nested(event, "TimeGenerated")
        or extract_nested(event, "timestamp")
        or ""
    )
    log_source = (
        extract_nested(event, "logSource")
        or extract_nested(event, "recordType")
        or extract_nested(event, "category")
        or ("SignInLogs" if "appDisplayName" in event or "conditionalAccessStatus" in event else "AuditLogs")
    )
    event_id = str(extract_nested(event, "id") or extract_nested(event, "eventId") or "")
    return {
        "userPrincipalName": str(upn),
        "ipAddress": str(ip_addr),
        "timestamp": str(timestamp),
        "logSource": str(log_source),
        "eventId": event_id,
    }


def builtin_rules() -> list[DetectionRule]:
    """Return the built-in Blue Team M365 / Entra ID / Sentinel detection rules."""
    return [
        DetectionRule(
            rule_id="BKH-001",
            name="BEC Malicious Inbox Rule or Mail Forwarding",
            description=(
                "Detects Exchange Online inbox rules or mailbox configurations that forward, "
                "redirect, delete, or hide messages—common indicators of Business Email Compromise."
            ),
            severity=Severity.HIGH,
            mitre=[
                MitreMapping("T1114.003", "Email Collection: Email Forwarding Rule", "Collection"),
                MitreMapping("T1564.008", "Hide Artifacts: Email Hiding Rules", "Defense Evasion"),
            ],
            log_sources=["OfficeActivity", "ExchangeAdmin", "AuditLogs"],
            field_patterns={
                "operation": r"^(New-InboxRule|Set-InboxRule|Set-Mailbox|UpdateInboxRules)$",
                "parameters": r"(ForwardTo|ForwardAsAttachmentTo|RedirectTo|DeleteMessage|MarkAsRead|MoveToFolder|RSS)",
            },
            analytic_type="pattern",
            containment_actions=[
                "Disable or remove the suspicious inbox/forwarding rule via Exchange Online PowerShell (Remove-InboxRule).",
                "Revoke active Entra ID refresh tokens and sign-in sessions (Revoke-MgUserSignInSession).",
                "Audit Sent Items and Message Trace logs for unauthorized external emails.",
            ],
        ),
        DetectionRule(
            rule_id="BKH-002",
            name="AiTM Phishing / Token Theft & Session Replay",
            description=(
                "Detects Adversary-in-the-Middle (AiTM) phishing indicators or session token replay "
                "across disparate IP addresses or user agents."
            ),
            severity=Severity.CRITICAL,
            mitre=[
                MitreMapping("T1557", "Adversary-in-the-Middle", "Credential Access"),
                MitreMapping("T1539", "Steal Web Session Cookie", "Credential Access"),
            ],
            log_sources=["SignInLogs", "AADNonInteractiveUserSignInLogs"],
            field_patterns={
                "riskDetail": r"(anonymizedIPAddress|maliciousIPAddress|unfamiliarFeatures|aitm|tokenReplay)",
            },
            analytic_type="aitm_session_replay",
            containment_actions=[
                "Immediately revoke all user sessions and refresh tokens (Revoke-MgUserSignInSession).",
                "Reset user password and require FIDO2/phishing-resistant MFA re-registration.",
                "Block the adversary IP/ASN in Entra ID Named Locations and Conditional Access.",
            ],
        ),
        DetectionRule(
            rule_id="BKH-003",
            name="Impossible Travel Sign-In Anomaly",
            description=(
                "Detects successful or attempted Entra ID sign-ins for the same user from "
                "geographically distant locations faster than physically possible (>800 km/h)."
            ),
            severity=Severity.HIGH,
            mitre=[
                MitreMapping("T1078.004", "Valid Accounts: Cloud Accounts", "Initial Access"),
            ],
            log_sources=["SignInLogs"],
            analytic_type="impossible_travel",
            containment_actions=[
                "Verify with the user whether either sign-in was legitimate or via corporate VPN.",
                "Revoke active sessions and enforce MFA step-up if unauthorized.",
            ],
        ),
        DetectionRule(
            rule_id="BKH-004",
            name="Malicious OAuth Application Consent Grant",
            description=(
                "Detects high-risk OAuth delegated or application permission grants "
                "(e.g., Mail.ReadWrite, Directory.ReadWrite.All, offline_access) to enterprise apps."
            ),
            severity=Severity.CRITICAL,
            mitre=[
                MitreMapping("T1550.001", "Use Alternate Authentication Material: Application Access Token", "Lateral Movement"),
                MitreMapping("T1098.003", "Account Manipulation: Additional Cloud Roles", "Persistence"),
            ],
            log_sources=["AuditLogs", "DirectoryAudits"],
            field_patterns={
                "activityDisplayName": r"^(Consent to application|Add delegated permission grant|Add app role assignment to service principal)$",
                "grantedPermissions": r"(Mail\.Read|Mail\.ReadWrite|Mail\.Send|MailboxSettings\.ReadWrite|Directory\.ReadWrite\.All|Files\.ReadWrite\.All|offline_access|RoleManagement\.ReadWrite\.Directory)",
            },
            analytic_type="pattern",
            containment_actions=[
                "Disable the Enterprise Application / Service Principal and revoke its OAuth2 permission grants.",
                "Revoke user sign-in sessions for the consenting user.",
                "Audit tenant-wide user consent settings and restrict consent to verified publishers.",
            ],
        ),
        DetectionRule(
            rule_id="BKH-005",
            name="MFA / Security Info Tampering",
            description=(
                "Detects registration of unauthorized MFA methods or disabling of strong authentication."
            ),
            severity=Severity.HIGH,
            mitre=[
                MitreMapping("T1556.006", "Modify Authentication Process: Multi-Factor Authentication", "Persistence"),
            ],
            log_sources=["AuditLogs", "DirectoryAudits"],
            field_patterns={
                "activityDisplayName": r"^(User registered security info|Disable Strong Authentication|Admin deleted security info|Update conditional access policy)$",
            },
            analytic_type="pattern",
            containment_actions=[
                "Inspect newly registered MFA methods in Entra ID and remove unrecognized authenticators.",
                "Revoke user sessions and reset credentials.",
            ],
        ),
    ]


def _parse_simple_yaml_rules(text: str) -> list[dict[str, Any]]:
    """Parse a bounded, safe YAML subset for detection rules without external dependencies."""
    rules: list[dict[str, Any]] = []
    current_rule: dict[str, Any] | None = None
    current_section: str | None = None
    current_mitre: dict[str, str] | None = None

    def _strip_quotes(val: str) -> str:
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            return val[1:-1]
        return val

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0 and stripped == "rules:":
            continue

        if stripped.startswith("- rule_id:") or (indent <= 2 and stripped.startswith("- ")):
            if current_rule is not None:
                if current_mitre is not None:
                    current_rule.setdefault("mitre", []).append(current_mitre)
                    current_mitre = None
                rules.append(current_rule)
            current_rule = {}
            current_section = None
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                current_rule[k.strip()] = _strip_quotes(v)
            continue

        if current_rule is None:
            continue

        if indent <= 4 and ":" in stripped and not stripped.startswith("- "):
            if current_mitre is not None:
                current_rule.setdefault("mitre", []).append(current_mitre)
                current_mitre = None
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip()
            if not val:
                current_section = key
                if key in {"log_sources", "containment_actions", "mitre"}:
                    current_rule[key] = []
                elif key == "field_patterns":
                    current_rule[key] = {}
            else:
                current_section = None
                if val.lower() in {"true", "false"}:
                    current_rule[key] = val.lower() == "true"
                else:
                    current_rule[key] = _strip_quotes(val)
            continue

        if current_section in {"log_sources", "containment_actions"} and stripped.startswith("- "):
            current_rule[current_section].append(_strip_quotes(stripped[2:]))
        elif current_section == "field_patterns" and ":" in stripped:
            fk, fv = stripped.split(":", 1)
            current_rule["field_patterns"][fk.strip()] = _strip_quotes(fv)
        elif current_section == "mitre":
            if stripped.startswith("- "):
                if current_mitre is not None:
                    current_rule["mitre"].append(current_mitre)
                current_mitre = {}
                rest = stripped[2:].strip()
                if ":" in rest:
                    mk, mv = rest.split(":", 1)
                    current_mitre[mk.strip()] = _strip_quotes(mv)
            elif current_mitre is not None and ":" in stripped:
                mk, mv = stripped.split(":", 1)
                current_mitre[mk.strip()] = _strip_quotes(mv)

    if current_rule is not None:
        if current_mitre is not None:
            current_rule.setdefault("mitre", []).append(current_mitre)
        rules.append(current_rule)
    return rules


def _dict_to_rule(item: dict[str, Any]) -> DetectionRule:
    mitre_items = [
        MitreMapping(
            technique_id=str(m.get("technique_id", "T1078")),
            technique_name=str(m.get("technique_name", "Unknown")),
            tactic=str(m.get("tactic", "Initial Access")),
        )
        for m in item.get("mitre", [])
        if isinstance(m, dict)
    ]
    field_patterns = {
        str(k): str(v)
        for k, v in (item.get("field_patterns") or {}).items()
    }
    for pattern in field_patterns.values():
        validate_safe_regex(pattern)

    return DetectionRule(
        rule_id=str(item["rule_id"]),
        name=str(item["name"]),
        description=str(item.get("description", "")),
        severity=Severity.from_str(str(item.get("severity", "medium"))),
        mitre=mitre_items,
        log_sources=[str(s) for s in item.get("log_sources", [])],
        field_patterns=field_patterns,
        analytic_type=str(item.get("analytic_type", "pattern")),
        containment_actions=[str(a) for a in item.get("containment_actions", [])],
        enabled=bool(item.get("enabled", True)),
    )


def load_rules_from_file(path: Path) -> list[DetectionRule]:
    """Load custom detection rules from a JSON or YAML file."""
    content = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(content)
        raw_rules = parsed.get("rules", parsed) if isinstance(parsed, dict) else parsed
    elif suffix in {".yaml", ".yml"}:
        raw_rules = _parse_simple_yaml_rules(content)
    else:
        raise ValueError(f"Unsupported rules file extension: {path.suffix!r} (use .json or .yaml)")

    if not isinstance(raw_rules, list):
        raise ValueError("Rules file must contain a list of rule objects.")
    return [_dict_to_rule(item) for item in raw_rules if isinstance(item, dict)]


class RuleEngine:
    """Evaluates normalized and analytic detection rules against M365/Sentinel logs."""

    def __init__(self, rules: list[DetectionRule] | None = None) -> None:
        self.rules = [r for r in (rules if rules is not None else builtin_rules()) if r.enabled]
        self._compiled_patterns: dict[str, list[tuple[str, re.Pattern[str]]]] = {}
        for rule in self.rules:
            compiled: list[tuple[str, re.Pattern[str]]] = []
            for field_name, pattern in rule.field_patterns.items():
                compiled.append((field_name, validate_safe_regex(pattern)))
            self._compiled_patterns[rule.rule_id] = compiled

    def evaluate(
        self,
        events: list[dict[str, Any]],
        min_severity: Severity = Severity.LOW,
    ) -> list[Alert]:
        """Run all enabled rules against events and return filtered Alerts."""
        alerts: list[Alert] = []
        counter = 0

        def _next_id() -> str:
            nonlocal counter
            counter += 1
            return f"ALT-{counter:04d}"

        for rule in self.rules:
            if rule.severity.rank < min_severity.rank:
                continue

            if rule.analytic_type == "impossible_travel":
                alerts.extend(self._eval_impossible_travel(rule, events, _next_id))
                continue

            if rule.analytic_type == "aitm_session_replay":
                alerts.extend(self._eval_aitm_and_replay(rule, events, _next_id))
                continue

            # Standard pattern-matching rule
            compiled = self._compiled_patterns.get(rule.rule_id, [])
            if not compiled:
                continue
            for event in events:
                matched_evidence: dict[str, Any] = {}
                all_matched = True
                for field_name, regex in compiled:
                    raw_val = extract_nested(event, field_name)
                    text_val = _flatten_to_text(raw_val)
                    if not text_val or safe_regex_search(regex, text_val) is None:
                        all_matched = False
                        break
                    matched_evidence[field_name] = text_val[:256]

                if all_matched:
                    meta = normalize_event_fields(event)
                    alerts.append(
                        Alert(
                            alert_id=_next_id(),
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            timestamp=meta["timestamp"],
                            user_principal_name=meta["userPrincipalName"],
                            ip_address=meta["ipAddress"],
                            mitre=list(rule.mitre),
                            evidence=matched_evidence,
                            containment_actions=list(rule.containment_actions),
                            event_id=meta["eventId"],
                            log_source=meta["logSource"],
                        )
                    )

        return alerts

    def _eval_aitm_and_replay(
        self,
        rule: DetectionRule,
        events: list[dict[str, Any]],
        next_id: Any,
    ) -> list[Alert]:
        """Detect both direct AiTM risk indicators and multi-IP session token replay."""
        alerts: list[Alert] = []
        compiled = self._compiled_patterns.get(rule.rule_id, [])
        seen_event_ids: set[int] = set()

        # 1. Direct pattern matches (e.g., riskDetail / tokenIssuerType / AiTM markers)
        for idx, event in enumerate(events):
            if not compiled:
                continue
            matched: dict[str, Any] = {}
            hit = True
            for field_name, regex in compiled:
                val = _flatten_to_text(extract_nested(event, field_name))
                if not val or safe_regex_search(regex, val) is None:
                    hit = False
                    break
                matched[field_name] = val[:256]
            if hit:
                seen_event_ids.add(idx)
                meta = normalize_event_fields(event)
                alerts.append(
                    Alert(
                        alert_id=next_id(),
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        timestamp=meta["timestamp"],
                        user_principal_name=meta["userPrincipalName"],
                        ip_address=meta["ipAddress"],
                        mitre=list(rule.mitre),
                        evidence=matched,
                        containment_actions=list(rule.containment_actions),
                        event_id=meta["eventId"],
                        log_source=meta["logSource"],
                    )
                )

        # 2. Session replay: same sessionId observed from >= 2 distinct IPs
        by_session: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        for idx, event in enumerate(events):
            sid = extract_nested(event, "sessionId")
            if isinstance(sid, str) and sid.strip():
                by_session.setdefault(sid.strip(), []).append((idx, event))

        for sid, group in by_session.items():
            ips = {normalize_event_fields(ev)["ipAddress"] for _, ev in group}
            ips.discard("")
            if len(ips) >= 2:
                # Emit alert on the latest event in the replayed session
                idx, latest_ev = group[-1]
                if idx in seen_event_ids:
                    continue
                meta = normalize_event_fields(latest_ev)
                alerts.append(
                    Alert(
                        alert_id=next_id(),
                        rule_id=rule.rule_id,
                        rule_name=f"{rule.name} (Session Replay)",
                        severity=rule.severity,
                        timestamp=meta["timestamp"],
                        user_principal_name=meta["userPrincipalName"],
                        ip_address=meta["ipAddress"],
                        mitre=list(rule.mitre),
                        evidence={
                            "sessionId": sid,
                            "distinctIps": sorted(ips),
                            "userAgents": sorted(
                                {
                                    str(extract_nested(ev, "userAgent") or "")
                                    for _, ev in group
                                    if extract_nested(ev, "userAgent")
                                }
                            ),
                        },
                        containment_actions=list(rule.containment_actions),
                        event_id=meta["eventId"],
                        log_source=meta["logSource"],
                    )
                )

        return alerts

    def _eval_impossible_travel(
        self,
        rule: DetectionRule,
        events: list[dict[str, Any]],
        next_id: Any,
    ) -> list[Alert]:
        """Detect impossible travel across sign-in events for the same UPN."""
        alerts: list[Alert] = []
        by_user: dict[str, list[tuple[datetime, dict[str, Any], float, float]]] = {}

        for event in events:
            meta = normalize_event_fields(event)
            upn = meta["userPrincipalName"].lower()
            if not upn:
                continue
            dt = _parse_timestamp(meta["timestamp"])
            lat = extract_nested(event, "location.geoCoordinates.latitude")
            lon = extract_nested(event, "location.geoCoordinates.longitude")
            if dt is None or not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
                continue
            by_user.setdefault(upn, []).append((dt, event, float(lat), float(lon)))

        for upn, entries in by_user.items():
            if len(entries) < 2:
                continue
            entries.sort(key=lambda x: x[0])
            for i in range(len(entries) - 1):
                dt1, ev1, lat1, lon1 = entries[i]
                dt2, ev2, lat2, lon2 = entries[i + 1]
                hours = (dt2 - dt1).total_seconds() / 3600.0
                if hours <= 0 or hours > 12.0:
                    continue
                distance_km = _haversine_km(lat1, lon1, lat2, lon2)
                speed_kmh = distance_km / hours
                if distance_km > 500.0 and speed_kmh > 800.0:
                    meta2 = normalize_event_fields(ev2)
                    meta1 = normalize_event_fields(ev1)
                    alerts.append(
                        Alert(
                            alert_id=next_id(),
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            timestamp=meta2["timestamp"],
                            user_principal_name=meta2["userPrincipalName"] or upn,
                            ip_address=meta2["ipAddress"],
                            mitre=list(rule.mitre),
                            evidence={
                                "previousIp": meta1["ipAddress"],
                                "currentIp": meta2["ipAddress"],
                                "previousLocation": extract_nested(ev1, "location.city") or f"{lat1},{lon1}",
                                "currentLocation": extract_nested(ev2, "location.city") or f"{lat2},{lon2}",
                                "distanceKm": round(distance_km, 1),
                                "elapsedHours": round(hours, 2),
                                "impliedSpeedKmh": round(speed_kmh, 1),
                            },
                            containment_actions=list(rule.containment_actions),
                            event_id=meta2["eventId"],
                            log_source=meta2["logSource"],
                        )
                    )
        return alerts
