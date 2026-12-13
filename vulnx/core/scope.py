from typing import Optional
from urllib.parse import urljoin, urlparse

from vulnx.config import LOCAL_HOSTS


class ScopeError(ValueError):
    """Raised when a URL is outside allowed scope or lacks authorization."""


class ScopeValidator:
    """Enforces target domain allowlist, excluded paths, and authorization checks."""

    def __init__(
        self,
        base_url: str,
        allowed_domains: Optional[list[str]] = None,
        exclude_paths: Optional[list[str]] = None,
        allow_subdomains: bool = False,
    ) -> None:
        parsed = urlparse(base_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ScopeError("Base URL tidak valid untuk scope validation.")

        self.base_url = base_url.strip()
        self.base_host = parsed.hostname.lower()
        self.allow_subdomains = allow_subdomains
        self.allowed_domains = (
            [d.strip().lower() for d in allowed_domains if d.strip()]
            if allowed_domains
            else [self.base_host]
        )
        self.exclude_paths = [
            p.strip().lower() for p in (exclude_paths or []) if p.strip()
        ]

    def normalize_url(self, candidate: str, current_url: Optional[str] = None) -> str:
        base = current_url or self.base_url
        joined = urljoin(base, candidate.strip())
        parsed = urlparse(joined)
        # Drop URL fragment (#section) to prevent duplicate crawl targets
        return parsed._replace(fragment="").geturl()

    def _host_matches(self, host: str) -> bool:
        for allowed in self.allowed_domains:
            if host == allowed:
                return True
            if self.allow_subdomains and host.endswith(f".{allowed}"):
                return True
        return False

    def is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False

        host = parsed.hostname.lower()
        if not self._host_matches(host):
            return False

        path = (parsed.path or "/").lower()
        for excluded in self.exclude_paths:
            if path == excluded or path.startswith(f"{excluded}/"):
                return False

        return True

    def validate_or_raise(self, url: str) -> str:
        normalized = self.normalize_url(url)
        if not self.is_in_scope(normalized):
            raise ScopeError(f"URL di luar scope yang diizinkan: {normalized}")
        return normalized

    @staticmethod
    def is_local_target(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return host in LOCAL_HOSTS

    @classmethod
    def require_authorization(
        cls,
        url: str,
        confirmed: bool,
        allow_localhost_without_flag: bool = True,
    ) -> None:
        if cls.is_local_target(url) and allow_localhost_without_flag:
            return
        if not confirmed:
            raise ScopeError(
                "Target non-localhost memerlukan konfirmasi otorisasi eksplisit (--yes / authorized_confirmed=True)."
            )
