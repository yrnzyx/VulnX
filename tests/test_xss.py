from html import escape
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from vulnx.config import ScanConfig
from vulnx.core.request import HttpClient
from vulnx.core.scope import ScopeError, ScopeValidator
from vulnx.scanners.xss import XSSScanner


def test_xss_scanner_detects_reflected_html_context():
    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        name = qs.get("name", ["guest"])[0]
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f"<html><body>Hello {name}</body></html>",
        )

    config = ScanConfig(target_url="http://127.0.0.1/dvwa/xss/?name=test", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)
    transport = httpx.MockTransport(handler)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = XSSScanner(config, client, scope).scan_url(config.target_url)

    assert len(findings) == 1
    assert findings[0].xss_type == "reflected"
    assert findings[0].context == "html"
    assert findings[0].encoding_status == "unencoded"
    assert findings[0].confidence == "High"


def test_xss_scanner_detects_attribute_context():
    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        q = qs.get("q", [""])[0]
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f'<html><body><input type="text" value="{q}"></body></html>',
        )

    config = ScanConfig(target_url="http://127.0.0.1/search?q=abc", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)
    transport = httpx.MockTransport(handler)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = XSSScanner(config, client, scope).scan_url(config.target_url)

    assert len(findings) == 1
    assert findings[0].context == "attribute"
    assert findings[0].encoding_status == "unencoded"


def test_xss_scanner_ignores_properly_encoded_output():
    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(urlparse(str(request.url)).query)
        name = escape(qs.get("name", [""])[0], quote=True)
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f"<html><body>Hello {name}</body></html>",
        )

    config = ScanConfig(target_url="http://127.0.0.1/safe?name=test", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)
    transport = httpx.MockTransport(handler)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        findings = XSSScanner(config, client, scope).scan_url(config.target_url)

    assert findings == []


def test_xss_scanner_detects_static_dom_source_sink():
    html = """
    <html><body>
      <div id="out"></div>
      <script>
        var msg = location.hash.substring(1);
        document.getElementById("out").innerHTML = msg;
      </script>
    </body></html>
    """
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, headers={"Content-Type": "text/html"}, text=html)
    )
    config = ScanConfig(target_url="http://127.0.0.1/dom", rate_limit=50.0)
    scope = ScopeValidator(config.target_url)

    with HttpClient(rate_limit=50.0, max_requests=10, transport=transport) as client:
        findings = XSSScanner(config, client, scope).scan_url(config.target_url)

    assert len(findings) == 1
    assert findings[0].xss_type == "dom-static"
    assert findings[0].context == "dom-source-sink"


def test_xss_scanner_requires_authorization_for_non_localhost():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    config = ScanConfig(
        target_url="https://example.com/search?q=1",
        authorized_confirmed=False,
        rate_limit=50.0,
    )
    scope = ScopeValidator(config.target_url)

    with HttpClient(rate_limit=50.0, max_requests=10, transport=transport) as client:
        with pytest.raises(ScopeError):
            XSSScanner(config, client, scope).scan_url(config.target_url)
