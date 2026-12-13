import httpx
import pytest

from vulnx.core.request import (
    HttpClient,
    HttpRequestError,
    MaxRequestsExceededError,
)
from vulnx.core.response import HttpResponse


def test_http_client_get_and_response_properties():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx"},
            text="<html><body>Hello VulnX</body></html>",
        )

    transport = httpx.MockTransport(handler)
    with HttpClient(rate_limit=50.0, max_requests=10, transport=transport) as client:
        resp = client.get("http://127.0.0.1/dvwa/", params={"id": "1"})
        assert isinstance(resp, HttpResponse)
        assert resp.status_code == 200
        assert resp.method == "GET"
        assert "id=1" in resp.url
        assert resp.get_header("server") == "nginx"
        assert resp.content_length > 0
        assert len(resp.sha256) == 64
        assert resp.is_success is True
        assert client.request_count == 1
        assert client.remaining_requests == 9


def test_http_client_post_form_and_redirect_history():
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://127.0.0.1/old":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/new"})
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    with HttpClient(rate_limit=50.0, max_requests=10, transport=transport) as client:
        resp = client.post("http://127.0.0.1/old", data={"user": "test"})
        assert resp.status_code == 200
        assert resp.url == "http://127.0.0.1/new"
        assert resp.is_redirect is True
        assert resp.history == ["http://127.0.0.1/old"]


def test_http_client_enforces_max_requests():
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    with HttpClient(rate_limit=50.0, max_requests=2, transport=transport) as client:
        client.get("http://127.0.0.1/")
        client.get("http://127.0.0.1/")
        with pytest.raises(MaxRequestsExceededError):
            client.get("http://127.0.0.1/")


def test_http_client_retries_and_raises_on_network_error():
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(handler)
    with HttpClient(
        rate_limit=50.0, max_requests=10, max_retries=1, transport=transport
    ) as client:
        with pytest.raises(HttpRequestError):
            client.get("http://127.0.0.1:9999/")
        assert attempts == 2
