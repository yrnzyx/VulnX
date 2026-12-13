import httpx

from vulnx.core.analyzer import HttpAnalyzer
from vulnx.core.request import HttpClient
from vulnx.core.response import HttpResponse


def test_http_analyzer_detects_missing_headers_cookies_and_tech():
    html = """
    <html>
      <head>
        <meta name="generator" content="WordPress 6.5" />
        <script src="/static/js/jquery-3.7.1.min.js"></script>
      </head>
      <body>
        <form><input type="hidden" name="csrfmiddlewaretoken" value="abc" /></form>
      </body>
    </html>
    """
    resp = HttpResponse(
        url="https://app.example.local/",
        method="GET",
        status_code=200,
        headers={
            "Server": "nginx/1.24.0",
            "X-Powered-By": "PHP/8.2",
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": "PHPSESSID=xyz123; Path=/",
        },
        text=html,
        content=html.encode("utf-8"),
        elapsed_ms=12.4,
    )

    result = HttpAnalyzer().analyze_response(resp)
    assert result.status_code == 200
    assert result.server == "nginx/1.24.0"

    missing_hdrs = {issue.header for issue in result.header_issues}
    assert "Strict-Transport-Security" in missing_hdrs
    assert "Content-Security-Policy" in missing_hdrs
    assert "X-Frame-Options" in missing_hdrs

    assert len(result.cookie_issues) == 1
    assert result.cookie_issues[0].cookie_name == "PHPSESSID"
    assert set(result.cookie_issues[0].missing_flags) == {"HttpOnly", "Secure", "SameSite"}

    tech_names = {t.name for t in result.technologies}
    assert {"Nginx", "PHP/8.2", "PHP", "WordPress 6.5", "Django", "jQuery"}.issubset(tech_names)


def test_technology_detector_does_not_guess_without_evidence():
    resp = HttpResponse(
        url="http://127.0.0.1/plain",
        method="GET",
        status_code=200,
        headers={"Content-Type": "text/plain"},
        text="plain response without signatures",
        content=b"plain response without signatures",
        elapsed_ms=3.1,
    )
    result = HttpAnalyzer().analyze_response(resp)
    assert result.technologies == []


def test_http_analyzer_with_mock_client():
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            headers={
                "Server": "Apache/2.4.58",
                "X-Content-Type-Options": "nosniff",
                "Content-Type": "text/html",
            },
            text="<html><body>OK</body></html>",
        )
    )
    with HttpClient(rate_limit=50.0, max_requests=5, transport=transport) as client:
        result = HttpAnalyzer().analyze_url("http://127.0.0.1/dvwa/", client)
    assert result.status_code == 200
    assert any(t.name == "Apache HTTP Server" for t in result.technologies)
    assert not any(h.header == "X-Content-Type-Options" for h in result.header_issues)
