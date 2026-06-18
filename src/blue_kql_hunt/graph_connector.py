"""Read-only Microsoft Graph & Log Analytics REST connector."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
LOG_ANALYTICS_BASE_URL = "https://api.loganalytics.io/v1"
ALLOWED_HOSTS = frozenset({"graph.microsoft.com", "api.loganalytics.io"})
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap per page
DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_MAX_PAGES = 10


class GraphConnectorError(RuntimeError):
    """Base error for Microsoft Graph / Log Analytics connector."""


class GraphAuthError(GraphConnectorError):
    """Raised when required Bearer token is missing or rejected."""


def _validate_endpoint_url(url: str) -> None:
    """Enforce HTTPS and strict host allowlist to prevent token leakage via SSRF."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise GraphConnectorError(f"Refusing non-HTTPS endpoint: {parsed.scheme!r}")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise GraphConnectorError(
            f"Refusing untrusted host {parsed.hostname!r}; allowed: {sorted(ALLOWED_HOSTS)}"
        )


def _get_env_token(env_var: str) -> str:
    """Read Bearer token from environment; fail closed if missing or empty."""
    token = os.environ.get(env_var, "").strip()
    if not token:
        raise GraphAuthError(
            f"Missing required environment variable {env_var}. "
            "Fail-closed: set a read-only Bearer token in the environment."
        )
    return token


def _http_get_json(url: str, token: str, timeout: int = DEFAULT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Perform a read-only authenticated GET request without logging or persisting tokens."""
    _validate_endpoint_url(url)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "blue-kql-hunt/0.1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - URL validated above
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GraphConnectorError("Response exceeded maximum allowed size (10 MiB).")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise GraphConnectorError("Unexpected non-object JSON response from API.")
            return data
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            raise GraphAuthError(
                f"API authentication/authorization failed with HTTP {exc.code}."
            ) from exc
        raise GraphConnectorError(f"API request failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise GraphConnectorError(f"Network error contacting API: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise GraphConnectorError(f"Invalid JSON payload received from API: {exc}") from exc


def _fetch_paginated(
    initial_url: str,
    token: str,
    log_source: str,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    next_url: str | None = initial_url
    pages = 0

    while next_url and pages < max_pages:
        payload = _http_get_json(next_url, token)
        items = payload.get("value", [])
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    enriched = dict(item)
                    enriched.setdefault("logSource", log_source)
                    records.append(enriched)
        next_link = payload.get("@odata.nextLink")
        next_url = str(next_link) if isinstance(next_link, str) and next_link.strip() else None
        pages += 1

    return records


def fetch_graph_logs(
    top: int = 100,
    include_sign_ins: bool = True,
    include_directory_audits: bool = True,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> list[dict[str, Any]]:
    """Fetch read-only Entra ID sign-ins and directory audit logs using GRAPH_TOKEN."""
    if top < 1 or top > 1000:
        raise ValueError("--top must be between 1 and 1000.")
    token = _get_env_token("GRAPH_TOKEN")
    events: list[dict[str, Any]] = []

    if include_sign_ins:
        sign_ins_url = f"{GRAPH_BASE_URL}/auditLogs/signIns?$top={top}"
        events.extend(_fetch_paginated(sign_ins_url, token, "SignInLogs", max_pages=max_pages))

    if include_directory_audits:
        audits_url = f"{GRAPH_BASE_URL}/auditLogs/directoryAudits?$top={top}"
        events.extend(
            _fetch_paginated(audits_url, token, "DirectoryAudits", max_pages=max_pages)
        )

    return events


def query_log_analytics(workspace_id: str, kql_query: str, timespan: str = "P1D") -> dict[str, Any]:
    """Execute a read-only KQL query against Azure Log Analytics using LOG_ANALYTICS_TOKEN."""
    ws_id = workspace_id.strip()
    if not ws_id or not all(c.isalnum() or c == "-" for c in ws_id):
        raise ValueError("Invalid Log Analytics workspace ID.")
    token = _get_env_token("LOG_ANALYTICS_TOKEN")
    url = f"{LOG_ANALYTICS_BASE_URL}/workspaces/{ws_id}/query"
    _validate_endpoint_url(url)

    body = json.dumps({"query": kql_query, "timespan": timespan}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "blue-kql-hunt/0.1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT_SECONDS) as resp:  # nosec B310
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GraphConnectorError("Log Analytics response exceeded 10 MiB.")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise GraphConnectorError("Unexpected non-object JSON response.")
            return data
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            raise GraphAuthError(
                f"Log Analytics authentication/authorization failed with HTTP {exc.code}."
            ) from exc
        raise GraphConnectorError(f"Log Analytics request failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise GraphConnectorError(f"Network error contacting Log Analytics: {exc.reason}") from exc
