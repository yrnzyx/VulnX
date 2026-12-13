from dataclasses import dataclass
import re

from bs4 import BeautifulSoup

from vulnx.core.response import HttpResponse


@dataclass(slots=True)
class TechMatch:
    """Evidence-backed technology detection item."""

    name: str
    category: str
    evidence: str
    confidence: str


class TechnologyDetector:
    """Detects web technologies strictly from verifiable HTTP/HTML evidence."""

    SERVER_SIGNATURES: list[tuple[str, str]] = [
        (r"nginx(?:/[\d.]+)?", "Nginx"),
        (r"apache(?:/[\d.]+)?", "Apache HTTP Server"),
        (r"microsoft-iis(?:/[\d.]+)?", "Microsoft IIS"),
        (r"caddy", "Caddy"),
        (r"litespeed", "LiteSpeed"),
    ]

    JS_LIBRARY_SIGNATURES: list[tuple[str, str]] = [
        (r"jquery(?:[-.]\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", "jQuery"),
        (r"bootstrap(?:[-.]\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", "Bootstrap"),
        (r"react(?:\.production|\.development)?(?:\.min)?\.js", "React"),
        (r"vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js", "Vue.js"),
        (r"angular(?:\.min)?\.js", "AngularJS"),
    ]

    def detect(self, response: HttpResponse) -> list[TechMatch]:
        findings: list[TechMatch] = []
        seen: set[tuple[str, str]] = set()

        def add(name: str, category: str, evidence: str, confidence: str) -> None:
            key = (name, category)
            if key not in seen:
                seen.add(key)
                findings.append(
                    TechMatch(
                        name=name,
                        category=category,
                        evidence=evidence,
                        confidence=confidence,
                    )
                )

        # 1. Web server from Server header
        server_hdr = response.get_header("Server")
        if server_hdr:
            for pattern, label in self.SERVER_SIGNATURES:
                m = re.search(pattern, server_hdr, re.IGNORECASE)
                if m:
                    add(label, "Web Server", f"Header Server: {m.group(0)}", "High")

        # 2. Server technology from X-Powered-By
        powered_by = response.get_header("X-Powered-By")
        if powered_by:
            add(
                powered_by.strip(),
                "Server Technology",
                f"Header X-Powered-By: {powered_by.strip()}",
                "High",
            )

        # 3. Session cookies as runtime/framework evidence
        set_cookies = " ".join(
            v for k, v in response.headers.items() if k.lower() == "set-cookie"
        )
        if "PHPSESSID" in set_cookies:
            add("PHP", "Server Technology", "Cookie: PHPSESSID", "High")
        if "JSESSIONID" in set_cookies:
            add("Java / Servlet", "Server Technology", "Cookie: JSESSIONID", "High")
        if "ASP.NET_SessionId" in set_cookies:
            add("ASP.NET", "Server Technology", "Cookie: ASP.NET_SessionId", "High")
        if "laravel_session" in set_cookies.lower():
            add("Laravel", "Framework", "Cookie: laravel_session", "High")

        # 4. HTML meta generator & script tags
        ctype = response.content_type.lower()
        if not ctype or "html" in ctype or "xhtml" in ctype:
            soup = BeautifulSoup(response.text, "html.parser")

            meta_gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
            if meta_gen and meta_gen.get("content"):
                gen_val = str(meta_gen.get("content")).strip()
                if gen_val:
                    add(gen_val, "CMS / Generator", f"<meta generator>: {gen_val}", "High")

            if "wp-content/" in response.text and "wp-includes/" in response.text:
                add("WordPress", "CMS", "HTML paths: wp-content/ & wp-includes/", "Medium")

            if soup.find("input", attrs={"name": "csrfmiddlewaretoken"}):
                add("Django", "Framework", "Form field: csrfmiddlewaretoken", "Medium")

            for script in soup.find_all("script", src=True):
                src = str(script.get("src"))
                for pattern, lib_name in self.JS_LIBRARY_SIGNATURES:
                    if re.search(pattern, src, re.IGNORECASE):
                        add(lib_name, "JavaScript Library", f"<script src='{src}'>", "High")

        return findings
