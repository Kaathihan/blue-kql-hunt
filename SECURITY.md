# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `blue-kql-hunt`, please report it privately via GitHub Security Advisories:

- [Report a Vulnerability](/security/advisories/new)

Please do not open public issues for unpatched security vulnerabilities.

## Threat Model

`blue-kql-hunt` processes untrusted security telemetry (JSON logs from Entra ID, Exchange Online, Defender XDR, and Microsoft Sentinel) and optional user-supplied detection rules. Primary threat vectors considered:

1. **Regular Expression Denial of Service (ReDoS)**: Malicious or poorly crafted custom rules could cause catastrophic backtracking against large log fields.
2. **Credential / Bearer Token Leakage**: `GRAPH_TOKEN` and `LOG_ANALYTICS_TOKEN` grant read access to sensitive tenant audit logs and must never be logged, persisted to disk, or transmitted to untrusted hosts.
3. **Server-Side Request Forgery (SSRF) via Pagination**: Malicious `@odata.nextLink` values could attempt to redirect authenticated requests to attacker-controlled servers.
4. **Supply Chain & CI/CD Tampering**: Unpinned GitHub Actions or excessive workflow permissions could allow repository or release compromise.

## Security Controls (OWASP / SLSA / CIS Alignment)

- **Fail-Closed Authentication**: `fetch-graph` and `query_log_analytics` require non-empty `GRAPH_TOKEN` / `LOG_ANALYTICS_TOKEN` environment variables and abort immediately if absent.
- **Zero Token Persistence or Logging**: Tokens are held only in memory for the `Authorization: Bearer` header and are never written to stdout, stderr, logs, or output JSON files.
- **Strict Host Allowlist & HTTPS Enforcement**: Outbound HTTP requests are restricted to `https://graph.microsoft.com` and `https://api.loganalytics.io` (including `@odata.nextLink` pagination), with 30-second timeouts and a 10 MiB per-page response cap.
- **ReDoS-Safe Bounded Regex**: Custom and built-in regexes are capped at 256 characters, statically screened to reject nested quantifiers and backreferences, and evaluated against field values truncated to 4,096 characters.
- **Minimal Attack Surface**: Zero third-party runtime dependencies; built strictly on the Python 3.11+ standard library.
- **Hardened CI/CD**:
  - All GitHub Actions pinned to full 40-character commit SHAs.
  - Top-level `permissions: {}` with least-privilege per-job permissions.
  - `persist-credentials: false` on `actions/checkout`.
  - Automated CodeQL (`security-extended`) scanning for Python and GitHub Actions.
  - Dependabot configured with grouped minor/patch updates, semver-major ignores, and a 7-day cooldown.

## Known Limits

- **YAML Rule Subset**: To maintain zero external runtime dependencies, the built-in YAML rule parser supports a safe, bounded subset of YAML (lists of rule dictionaries, scalar strings/booleans, and nested `mitre` / `field_patterns` mappings) rather than full YAML 1.2 anchors/tags. Use JSON rules for complex structures.
- **Single-Tenant Pagination Cap**: `fetch-graph` caps pagination at 10 pages per endpoint by default to prevent unbounded memory consumption.
- **Read-Only Scope**: `blue-kql-hunt` generates Responder Containment Plans as guidance; it never executes mutating actions against your Microsoft 365 tenant.
