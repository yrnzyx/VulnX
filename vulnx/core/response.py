from dataclasses import dataclass, field
import hashlib
from typing import Optional

import httpx


@dataclass(slots=True)
class HttpResponse:
    """Normalized HTTP response container for VulnX."""

    url: str
    method: str
    status_code: int
    headers: dict[str, str]
    text: str
    content: bytes
    elapsed_ms: float
    history: list[str] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def content_length(self) -> int:
        return len(self.content)

    @property
    def content_type(self) -> str:
        return self.get_header("content-type") or ""

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400 or len(self.history) > 0

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 400

    def get_header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return default

    @classmethod
    def from_httpx(cls, response: httpx.Response, elapsed_ms: float) -> "HttpResponse":
        headers = {str(k): str(v) for k, v in response.headers.items()}
        history = [str(r.url) for r in response.history]
        return cls(
            url=str(response.url),
            method=response.request.method,
            status_code=response.status_code,
            headers=headers,
            text=response.text,
            content=response.content,
            elapsed_ms=round(elapsed_ms, 2),
            history=history,
        )
