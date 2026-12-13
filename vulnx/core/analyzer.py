from dataclasses import dataclass, field
from typing import Optional

from vulnx.core.request import HttpClient
from vulnx.core.response import HttpResponse
from vulnx.scanners.headers import CookieIssue, HeaderAnalyzer, HeaderIssue
from vulnx.scanners.technology import TechMatch, TechnologyDetector


@dataclass(slots=True)
class HttpAnalysisResult:
    """Combined HTTP metadata, security header, cookie, and technology analysis."""

    url: str
    status_code: int
    elapsed_ms: float
    content_type: str
    content_length: int
    server: Optional[str]
    redirect_chain: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    header_issues: list[HeaderIssue] = field(default_factory=list)
    cookie_issues: list[CookieIssue] = field(default_factory=list)
    technologies: list[TechMatch] = field(default_factory=list)


class HttpAnalyzer:
    """Coordinates HTTP inspection, security header checks, and tech detection."""

    def __init__(self) -> None:
        self.header_analyzer = HeaderAnalyzer()
        self.tech_detector = TechnologyDetector()

    def analyze_response(self, response: HttpResponse) -> HttpAnalysisResult:
        return HttpAnalysisResult(
            url=response.url,
            status_code=response.status_code,
            elapsed_ms=response.elapsed_ms,
            content_type=response.content_type,
            content_length=response.content_length,
            server=response.get_header("Server"),
            redirect_chain=list(response.history),
            headers=dict(response.headers),
            header_issues=self.header_analyzer.analyze_headers(response),
            cookie_issues=self.header_analyzer.analyze_cookies(response),
            technologies=self.tech_detector.detect(response),
        )

    def analyze_url(self, url: str, client: HttpClient) -> HttpAnalysisResult:
        response = client.get(url)
        return self.analyze_response(response)
