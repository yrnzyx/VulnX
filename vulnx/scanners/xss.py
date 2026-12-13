from dataclasses import dataclass
import re
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
import uuid

from bs4 import BeautifulSoup

from vulnx.config import ScanConfig
from vulnx.core.request import HttpClient, HttpRequestError, MaxRequestsExceededError
from vulnx.core.response import HttpResponse
from vulnx.core.scope import ScopeValidator


@dataclass(slots=True)
class XSSFinding:
    """Represents a non-destructive XSS reflection or static DOM sink finding."""

    url: str
    parameter: str
    method: str
    xss_type: str
    context: str
    test_input: str
    encoding_status: str
    severity: str
    confidence: str
    evidence: str
    status_code: int
    recommendation: str = (
        "Terapkan context-aware output encoding (HTML entity, attribute, JS encoding) "
        "dan gunakan Content-Security-Policy serta hindari DOM sink berbahaya seperti innerHTML/eval."
    )


class XSSScanner:
    """Non-destructive context-aware Reflected XSS & static DOM XSS scanner."""

    DOM_SOURCES = re.compile(
        r"\b(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name)\b"
    )
    DOM_SINKS = re.compile(
        r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|\beval\s*\(|insertAdjacentHTML\s*\()"
    )

    def __init__(
        self,
        config: ScanConfig,
        client: HttpClient,
        scope: ScopeValidator,
    ) -> None:
        self.config = config
        self.client = client
        self.scope = scope

    @staticmethod
    def generate_marker() -> str:
        return f"vx_{uuid.uuid4().hex[:8]}"

    @staticmethod
    def extract_params(url: str) -> list[str]:
        parsed = urlparse(url)
        if not parsed.query:
            return []
        return list(parse_qs(parsed.query, keep_blank_values=True).keys())

    @staticmethod
    def build_injected_url(url: str, param: str, value: str) -> str:
        parsed = urlparse(url)
        query_dict = parse_qs(parsed.query, keep_blank_values=True)
        query_dict[param] = [value]
        new_query = urlencode(query_dict, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _safe_get(self, url: str) -> Optional[HttpResponse]:
        try:
            return self.client.get(url)
        except (HttpRequestError, MaxRequestsExceededError):
            return None

    @staticmethod
    def detect_reflection_context(html: str, marker: str) -> Optional[str]:
        if marker not in html:
            return None

        soup = BeautifulSoup(html, "html.parser")
        for script in soup.find_all("script"):
            if script.string and marker in script.string:
                return "javascript"

        for tag in soup.find_all(True):
            for attr_val in tag.attrs.values():
                if isinstance(attr_val, list):
                    joined = " ".join(str(v) for v in attr_val)
                    if marker in joined:
                        return "attribute"
                elif marker in str(attr_val):
                    return "attribute"

        return "html"

    @staticmethod
    def check_encoding_status(text: str, marker: str, context: str) -> str:
        if context == "html":
            raw_probe = f"{marker}<vx>"
            if raw_probe in text:
                return "unencoded"
            if f"{marker}&lt;vx&gt;" in text:
                return "encoded"
            return "partially-encoded"

        if context == "attribute":
            if f'{marker}"vx' in text or f"{marker}'vx" in text:
                return "unencoded"
            if f"{marker}&quot;vx" in text or f"{marker}&#x27;vx" in text or f"{marker}&#39;vx" in text:
                return "encoded"
            return "partially-encoded"

        if context == "javascript":
            if f"{marker}';//" in text or f'{marker}";//' in text:
                return "unencoded"
            return "encoded"

        return "encoded"

    @classmethod
    def analyze_dom_sources_sinks(cls, html: str, url: str) -> list[XSSFinding]:
        findings: list[XSSFinding] = []
        soup = BeautifulSoup(html, "html.parser")
        for idx, script in enumerate(soup.find_all("script"), start=1):
            code = script.string or ""
            if not code.strip():
                continue
            src_match = cls.DOM_SOURCES.search(code)
            sink_match = cls.DOM_SINKS.search(code)
            if src_match and sink_match:
                findings.append(
                    XSSFinding(
                        url=url,
                        parameter=f"script#{idx}",
                        method="GET",
                        xss_type="dom-static",
                        context="dom-source-sink",
                        test_input="static-analysis",
                        encoding_status="n/a",
                        severity="Medium",
                        confidence="Low",
                        evidence=(
                            f"DOM source '{src_match.group(0)}' dan sink "
                            f"'{sink_match.group(0).strip()}' ditemukan dalam blok <script>."
                        ),
                        status_code=200,
                    )
                )
        return findings

    def scan_url(
        self, url: str, params: Optional[list[str]] = None
    ) -> list[XSSFinding]:
        self.scope.validate_or_raise(url)
        ScopeValidator.require_authorization(
            url, confirmed=self.config.authorized_confirmed
        )

        findings: list[XSSFinding] = []
        baseline = self._safe_get(url)
        if baseline is None:
            return []

        # Static DOM XSS check on baseline HTML
        if "html" in baseline.content_type.lower() or not baseline.content_type:
            findings.extend(self.analyze_dom_sources_sinks(baseline.text, url))

        target_params = params if params is not None else self.extract_params(url)
        for param in target_params:
            marker = self.generate_marker()
            probe_url = self.build_injected_url(url, param, marker)
            resp = self._safe_get(probe_url)
            if resp is None:
                continue

            context = self.detect_reflection_context(resp.text, marker)
            if context is None:
                continue

            if context == "html":
                char_probe = f"{marker}<vx>"
            elif context == "attribute":
                char_probe = f'{marker}"vx'
            else:
                char_probe = f"{marker}';//"

            char_resp = self._safe_get(self.build_injected_url(url, param, char_probe))
            if char_resp is None:
                continue

            enc_status = self.check_encoding_status(char_resp.text, marker, context)
            if enc_status == "unencoded":
                findings.append(
                    XSSFinding(
                        url=url,
                        parameter=param,
                        method="GET",
                        xss_type="reflected",
                        context=context,
                        test_input=char_probe,
                        encoding_status=enc_status,
                        severity="Medium",
                        confidence="High",
                        evidence=(
                            f"Marker '{char_probe}' ter-reflect tanpa encoding pada konteks {context}."
                        ),
                        status_code=char_resp.status_code,
                    )
                )

        return findings
