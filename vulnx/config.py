from dataclasses import dataclass, field
from urllib.parse import urlparse


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(slots=True)
class ScanConfig:
    """Central security and operational configuration for VulnX."""

    target_url: str
    allowed_domains: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(
        default_factory=lambda: ["/logout", "/signout", "/exit"]
    )
    rate_limit: float = 5.0
    timeout: float = 10.0
    max_depth: int = 2
    max_requests: int = 100
    safe_mode: bool = True
    authorized_confirmed: bool = False
    allow_subdomains: bool = False
    db_path: str = "reports/vulnx.db"
    custom_headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.target_url = self.target_url.strip()
        parsed = urlparse(self.target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(
                "target_url harus menggunakan skema http:// atau https:// dengan host valid."
            )

        if not (0.1 <= self.rate_limit <= 50.0):
            raise ValueError("rate_limit harus berada di antara 0.1 dan 50.0 req/s.")
        if not (1.0 <= self.timeout <= 60.0):
            raise ValueError("timeout harus berada di antara 1.0 dan 60.0 detik.")
        if not (1 <= self.max_depth <= 10):
            raise ValueError("max_depth harus berada di antara 1 dan 10.")
        if not (1 <= self.max_requests <= 5000):
            raise ValueError("max_requests harus berada di antara 1 dan 5000.")

        host = (parsed.hostname or "").lower()
        if not self.allowed_domains and host:
            self.allowed_domains = [host]
        else:
            self.allowed_domains = [d.strip().lower() for d in self.allowed_domains if d.strip()]

    @property
    def target_host(self) -> str:
        return (urlparse(self.target_url).hostname or "").lower()

    def is_localhost(self) -> bool:
        return self.target_host in LOCAL_HOSTS
