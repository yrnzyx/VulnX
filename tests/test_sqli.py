from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from vulnx.config import ScanConfig
from vulnx.core.request import HttpClient
from vulnx.core.scope import ScopeError, ScopeValidator
from vulnx.scanners.sqli import SQLiScanner


def test_sqli_scanner_detects_error_based_mysql():
    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        val = qs.get("id", [""])[0]
        if "'" in val:
            return httpx.Response(
                500,
                text="You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
            )
        return httpx.Response(200, text="<html><body>User: admin</body></html>")

    config = ScanConfig(target_url="http://127.0.0.1/dvwa/sqli/?id=1", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)
    transport = httpx.MockTransport(handler)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = SQLiScanner(config, client, scope).scan_url(config.target_url)

    assert len(findings) == 1
    assert findings[0].parameter == "id"
    assert findings[0].technique == "error-based"
    assert findings[0].dbms_hint == "MySQL"
    assert findings[0].confidence == "High"


def test_sqli_scanner_detects_differential_response():
    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        val = qs.get("id", [""])[0]
        if "1'='2" in val:
            return httpx.Response(200, text="<html><body>No record found.</body></html>")
        return httpx.Response(
            200,
            text="<html><body>Record #1: Alice, Email: alice@example.local, Role: user, Active: true</body></html>",
        )

    config = ScanConfig(target_url="http://127.0.0.1/item?id=1", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)
    transport = httpx.MockTransport(handler)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = SQLiScanner(config, client, scope).scan_url(config.target_url)

    assert len(findings) == 1
    assert findings[0].technique == "differential-response"
    assert findings[0].confidence == "Medium"


def test_sqli_scanner_clean_endpoint_returns_empty():
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text="<html><body>Static safe page</body></html>")
    )
    config = ScanConfig(target_url="http://127.0.0.1/safe?id=1", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = SQLiScanner(config, client, scope).scan_url(config.target_url)

    assert findings == []


def test_sqli_scanner_requires_authorization_for_non_localhost():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    config = ScanConfig(
        target_url="https://example.com/item?id=1",
        authorized_confirmed=False,
        rate_limit=50.0,
    )
    scope = ScopeValidator(config.target_url)

    with HttpClient(rate_limit=50.0, max_requests=10, transport=transport) as client:
        with pytest.raises(ScopeError):
            SQLiScanner(config, client, scope).scan_url(config.target_url)
