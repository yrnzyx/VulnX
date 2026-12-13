import threading
import time
from typing import Any, Optional

import httpx

from vulnx import __version__
from vulnx.core.response import HttpResponse


class MaxRequestsExceededError(RuntimeError):
    """Raised when configured maximum request budget is reached."""


class HttpRequestError(RuntimeError):
    """Raised when an HTTP request fails after configured retries."""


class RateLimiter:
    """Thread-safe interval rate limiter (requests per second)."""

    def __init__(self, requests_per_second: float = 5.0) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second harus lebih besar dari 0.")
        self.requests_per_second = requests_per_second
        self._min_interval = 1.0 / requests_per_second
        self._lock = threading.Lock()
        self._last_request_at: float = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_at
            if self._last_request_at > 0 and elapsed < self._min_interval:
                time.sleep(self._min_interval - elapsed)
            self._last_request_at = time.monotonic()


class HttpClient:
    """Controlled HTTP client with rate limiting, retries, and request budget."""

    def __init__(
        self,
        timeout: float = 10.0,
        rate_limit: float = 5.0,
        max_requests: int = 100,
        max_retries: int = 2,
        follow_redirects: bool = True,
        headers: Optional[dict[str, str]] = None,
        cookies: Optional[dict[str, str]] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests minimal 1.")
        if max_retries < 0:
            raise ValueError("max_retries tidak boleh negatif.")

        default_headers = {
            "User-Agent": f"VulnX/{__version__} (Authorized Security Assessment)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        }
        if headers:
            default_headers.update(headers)

        self.timeout = timeout
        self.max_requests = max_requests
        self.max_retries = max_retries
        self.rate_limiter = RateLimiter(rate_limit)
        self._request_count = 0
        self._count_lock = threading.Lock()

        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers=default_headers,
            cookies=cookies,
            transport=transport,
        )

    @property
    def request_count(self) -> int:
        return self._request_count

    @property
    def remaining_requests(self) -> int:
        return max(0, self.max_requests - self._request_count)

    def _consume_budget(self) -> None:
        with self._count_lock:
            if self._request_count >= self.max_requests:
                raise MaxRequestsExceededError(
                    f"Batas maksimum request ({self.max_requests}) telah tercapai."
                )
            self._request_count += 1

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[dict[str, Any]] = None,
        data: Optional[dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> HttpResponse:
        last_error: Optional[Exception] = None

        for attempt in range(self.max_retries + 1):
            self._consume_budget()
            self.rate_limiter.wait()

            start = time.perf_counter()
            try:
                raw_response = self._client.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    data=data,
                    json=json_body,
                    headers=headers,
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return HttpResponse.from_httpx(raw_response, elapsed_ms)
            except (httpx.TimeoutException, httpx.RequestError) as exc:
                last_error = exc
                if attempt < self.max_retries:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise HttpRequestError(
                    f"Request {method.upper()} {url} gagal setelah {attempt + 1} percobaan: {exc}"
                ) from exc

        raise HttpRequestError(f"Request gagal: {last_error}")

    def get(
        self,
        url: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> HttpResponse:
        return self.request("GET", url, params=params, headers=headers)

    def post(
        self,
        url: str,
        *,
        data: Optional[dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> HttpResponse:
        return self.request(
            "POST", url, data=data, json_body=json_body, headers=headers
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
