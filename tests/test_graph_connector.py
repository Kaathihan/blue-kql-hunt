"""Tests for read-only Microsoft Graph / Log Analytics REST connector."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

import pytest

from blue_kql_hunt.graph_connector import (
    GraphAuthError,
    GraphConnectorError,
    fetch_graph_logs,
    query_log_analytics,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self, _n: int = -1) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def test_fetch_graph_fails_closed_when_token_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAPH_TOKEN", raising=False)
    with pytest.raises(GraphAuthError):
        fetch_graph_logs()

    monkeypatch.setenv("GRAPH_TOKEN", "   ")
    with pytest.raises(GraphAuthError):
        fetch_graph_logs()


def test_query_log_analytics_fails_closed_when_token_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LOG_ANALYTICS_TOKEN", raising=False)
    with pytest.raises(GraphAuthError):
        query_log_analytics("12345678-1234-1234-1234-1234567890ab", "SigninLogs | take 5")


def test_fetch_graph_paginated_and_does_not_leak_token(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.supersecret"
    monkeypatch.setenv("GRAPH_TOKEN", secret_token)

    seen_urls: list[str] = []
    seen_auth_headers: list[str] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> _FakeHTTPResponse:
        assert timeout == 30
        seen_urls.append(req.full_url)
        seen_auth_headers.append(req.get_header("Authorization") or "")

        if "signIns" in req.full_url and "skiptoken" not in req.full_url:
            return _FakeHTTPResponse(
                {
                    "value": [{"id": "s1", "userPrincipalName": "u1@contoso.com"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=page2",
                }
            )
        if "signIns" in req.full_url and "skiptoken=page2" in req.full_url:
            return _FakeHTTPResponse(
                {"value": [{"id": "s2", "userPrincipalName": "u2@contoso.com"}]}
            )
        return _FakeHTTPResponse(
            {"value": [{"id": "d1", "activityDisplayName": "Consent to application"}]}
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    events = fetch_graph_logs(top=50)
    assert len(events) == 3
    assert events[0]["logSource"] == "SignInLogs"
    assert events[2]["logSource"] == "DirectoryAudits"
    assert all(h == f"Bearer {secret_token}" for h in seen_auth_headers)
    assert secret_token not in json.dumps(events)
    assert len(seen_urls) == 3


def test_fetch_graph_rejects_untrusted_next_link_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAPH_TOKEN", "valid-looking-token")

    def fake_urlopen(_req: urllib.request.Request, timeout: int = 30) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(
            {
                "value": [{"id": "s1"}],
                "@odata.nextLink": "https://evil.attacker.example/steal-token",
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    with pytest.raises(GraphConnectorError, match="untrusted host"):
        fetch_graph_logs(include_directory_audits=False)
