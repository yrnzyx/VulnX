from dataclasses import dataclass, field
from urllib.parse import urlparse

from vulnx.core.response import HttpResponse


@dataclass(slots=True)
class HeaderIssue:
    """Represents a missing or misconfigured HTTP security header."""

    header: str
    status: str
    severity: str
    detail: str
    recommendation: str


@dataclass(slots=True)
class CookieIssue:
    """Represents missing security attributes on a Set-Cookie header."""

    cookie_name: str
    missing_flags: list[str] = field(default_factory=list)
    severity: str = "Low"


class HeaderAnalyzer:
    """Analyzes HTTP security headers and cookie attributes."""

    SECURITY_HEADERS: list[tuple[str, str, str, str]] = [
        (
            "Content-Security-Policy",
            "Medium",
            "Header Content-Security-Policy tidak ditemukan.",
            "Terapkan Content-Security-Policy untuk membatasi sumber script dan mitigasi XSS.",
        ),
        (
            "X-Frame-Options",
            "Low",
            "Header X-Frame-Options tidak ditemukan.",
            "Setel X-Frame-Options: DENY atau SAMEORIGIN untuk mencegah clickjacking.",
        ),
        (
            "X-Content-Type-Options",
            "Low",
            "Header X-Content-Type-Options tidak ditemukan.",
            "Setel X-Content-Type-Options: nosniff untuk mencegah MIME sniffing.",
        ),
        (
            "Referrer-Policy",
            "Info",
            "Header Referrer-Policy tidak ditemukan.",
            "Setel Referrer-Policy (misal strict-origin-when-cross-origin).",
        ),
        (
            "Permissions-Policy",
            "Info",
            "Header Permissions-Policy tidak ditemukan.",
            "Batasi fitur browser sensitif menggunakan Permissions-Policy.",
        ),
    ]

    def analyze_headers(self, response: HttpResponse) -> list[HeaderIssue]:
        issues: list[HeaderIssue] = []
        scheme = urlparse(response.url).scheme.lower()

        if scheme == "https" and not response.get_header("Strict-Transport-Security"):
            issues.append(
                HeaderIssue(
                    header="Strict-Transport-Security",
                    status="missing",
                    severity="Medium",
                    detail="Header HSTS tidak ditemukan pada endpoint HTTPS.",
                    recommendation="Aktifkan Strict-Transport-Security (max-age=31536000; includeSubDomains).",
                )
            )

        for header_name, severity, detail, recommendation in self.SECURITY_HEADERS:
            value = response.get_header(header_name)
            if not value:
                issues.append(
                    HeaderIssue(
                        header=header_name,
                        status="missing",
                        severity=severity,
                        detail=detail,
                        recommendation=recommendation,
                    )
                )
            elif header_name == "X-Content-Type-Options" and value.strip().lower() != "nosniff":
                issues.append(
                    HeaderIssue(
                        header=header_name,
                        status="misconfigured",
                        severity="Low",
                        detail=f"Nilai X-Content-Type-Options '{value}' bukan 'nosniff'.",
                        recommendation="Ubah nilai X-Content-Type-Options menjadi 'nosniff'.",
                    )
                )

        return issues

    def analyze_cookies(self, response: HttpResponse) -> list[CookieIssue]:
        issues: list[CookieIssue] = []
        scheme = urlparse(response.url).scheme.lower()

        raw_cookies = [
            v for k, v in response.headers.items() if k.lower() == "set-cookie"
        ]
        for raw in raw_cookies:
            parts = [p.strip() for p in raw.split(";") if p.strip()]
            if not parts:
                continue
            cookie_name = parts[0].split("=", 1)[0].strip()
            flags_lower = {p.lower().split("=", 1)[0] for p in parts[1:]}

            missing: list[str] = []
            if "httponly" not in flags_lower:
                missing.append("HttpOnly")
            if scheme == "https" and "secure" not in flags_lower:
                missing.append("Secure")
            if "samesite" not in flags_lower:
                missing.append("SameSite")

            if missing:
                severity = "Medium" if "HttpOnly" in missing else "Low"
                issues.append(
                    CookieIssue(
                        cookie_name=cookie_name,
                        missing_flags=missing,
                        severity=severity,
                    )
                )
        return issues
