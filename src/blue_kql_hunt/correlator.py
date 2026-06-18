"""Incident correlation and Responder Containment Plan generator."""

from __future__ import annotations

from blue_kql_hunt.models import (
    Alert,
    ContainmentStep,
    Incident,
    MitreMapping,
    Severity,
)


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _build_containment_plan(
    alerts: list[Alert],
    users: list[str],
    ips: list[str],
) -> list[ContainmentStep]:
    steps: list[ContainmentStep] = []
    seen_actions: set[str] = set()
    priority = 1

    user_target = ", ".join(users) if users else "affected account(s)"
    ip_target = ", ".join(ips) if ips else "suspicious source IP(s)"

    # Priority 1: Session & Token Revocation if identity/session compromise detected
    if users:
        action = "Revoke all active Entra ID refresh tokens and sign-in sessions (Revoke-MgUserSignInSession)."
        seen_actions.add(action)
        steps.append(
            ContainmentStep(
                priority=priority,
                action=action,
                target=user_target,
                rationale="Terminates stolen AiTM session cookies and OAuth refresh tokens immediately.",
            )
        )
        priority += 1

    # Rule-specific containment actions
    for alert in alerts:
        for action in alert.containment_actions:
            if action in seen_actions:
                continue
            seen_actions.add(action)
            target = user_target
            if "IP" in action or "ASN" in action or "Named Locations" in action:
                target = ip_target
            steps.append(
                ContainmentStep(
                    priority=priority,
                    action=action,
                    target=target,
                    rationale=f"Triggered by {alert.rule_id} ({alert.rule_name}).",
                )
            )
            priority += 1

    # Always include evidence preservation step
    preserve_action = "Export and preserve Entra ID SignInLogs, DirectoryAudits, and Unified Audit Logs (90+ day retention)."
    if preserve_action not in seen_actions:
        steps.append(
            ContainmentStep(
                priority=priority,
                action=preserve_action,
                target=f"Users: {user_target} | IPs: {ip_target}",
                rationale="Ensures forensic chain-of-custody before remediation alters tenant state.",
            )
        )

    return steps


def correlate_alerts(alerts: list[Alert]) -> tuple[list[Incident], list[Alert]]:
    """Correlate alerts by userPrincipalName and ipAddress into prioritized Incidents."""
    if not alerts:
        return [], []

    uf = _UnionFind(len(alerts))
    by_user: dict[str, int] = {}
    by_ip: dict[str, int] = {}

    for idx, alert in enumerate(alerts):
        upn = alert.user_principal_name.strip().lower()
        ip = alert.ip_address.strip()
        if upn:
            if upn in by_user:
                uf.union(idx, by_user[upn])
            else:
                by_user[upn] = idx
        if ip:
            if ip in by_ip:
                uf.union(idx, by_ip[ip])
            else:
                by_ip[ip] = idx

    groups: dict[int, list[Alert]] = {}
    for idx, alert in enumerate(alerts):
        root = uf.find(idx)
        groups.setdefault(root, []).append(alert)

    incidents: list[Incident] = []
    for group_alerts in groups.values():
        group_alerts.sort(key=lambda a: a.timestamp or "")
        users = sorted({a.user_principal_name for a in group_alerts if a.user_principal_name})
        ips = sorted({a.ip_address for a in group_alerts if a.ip_address})

        mitre_map: dict[str, MitreMapping] = {}
        for alert in group_alerts:
            for m in alert.mitre:
                mitre_map.setdefault(m.technique_id, m)
        mitre_list = sorted(mitre_map.values(), key=lambda m: m.technique_id)

        max_sev = max(group_alerts, key=lambda a: a.severity.rank).severity
        # Escalate HIGH -> CRITICAL when multi-stage attack chain is observed
        if max_sev == Severity.HIGH and (len(mitre_list) >= 2 or len(group_alerts) >= 3):
            incident_sev = Severity.CRITICAL
        else:
            incident_sev = max_sev

        risk_score = min(
            100,
            incident_sev.base_score
            + max(0, len(group_alerts) - 1) * 5
            + max(0, len(mitre_list) - 1) * 5,
        )

        timestamps = [a.timestamp for a in group_alerts if a.timestamp]
        first_seen = min(timestamps) if timestamps else ""
        last_seen = max(timestamps) if timestamps else ""

        primary_entity = users[0] if users else (ips[0] if ips else "Unknown Entity")
        rule_names = sorted({a.rule_name for a in group_alerts})
        title = f"{primary_entity}: {', '.join(rule_names[:2])}"
        if len(rule_names) > 2:
            title += f" (+{len(rule_names) - 2} more)"

        incidents.append(
            Incident(
                incident_id="",  # assigned after priority sorting
                title=title,
                severity=incident_sev,
                risk_score=risk_score,
                first_seen=first_seen,
                last_seen=last_seen,
                affected_users=users,
                source_ips=ips,
                mitre_techniques=mitre_list,
                alerts=group_alerts,
                containment_plan=_build_containment_plan(group_alerts, users, ips),
            )
        )

    incidents.sort(
        key=lambda inc: (inc.severity.rank, inc.risk_score, len(inc.alerts)),
        reverse=True,
    )
    for idx, inc in enumerate(incidents, start=1):
        inc.incident_id = f"INC-{idx:04d}"

    return incidents, []
