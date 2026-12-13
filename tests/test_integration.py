from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import parse_qs, urlparse

from typer.testing import CliRunner

from vulnx.cli import app

runner = CliRunner()


class _DemoLabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/":
            body = (
                "<html><head><title>Lab</title></head><body>"
                '<a href="/sqli?id=1">SQLi</a>'
                '<a href="/xss?name=guest">XSS</a>'
                "</body></html>"
            )
            self._send(200, body, {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2"})
            return

        if parsed.path == "/sqli":
            val = qs.get("id", ["1"])[0]
            if "'" in val:
                self._send(
                    500,
                    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
                )
            else:
                self._send(200, "<html><body>User #1</body></html>")
            return

        if parsed.path == "/xss":
            name = qs.get("name", ["guest"])[0]
            self._send(200, f"<html><body>Hello {name}</body></html>")
            return

        self._send(404, "Not Found")

    def _send(self, code: int, body: str, extra_headers: dict[str, str] | None = None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


def test_full_pipeline_against_local_http_server(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}/"
        json_out = tmp_path / "scan.json"
        html_out = tmp_path / "scan.html"

        res_scan = runner.invoke(
            app,
            [
                "scan",
                base_url,
                "--max-depth",
                "2",
                "--max-requests",
                "50",
                "--rate-limit",
                "50",
                "--format",
                "json",
                "--output",
                str(json_out),
            ],
        )
        assert res_scan.exit_code == 0, res_scan.stdout
        assert json_out.exists()

        data = json.loads(json_out.read_text(encoding="utf-8"))
        vuln_types = [f["vulnerability_type"] for f in data["findings"]]
        assert any("SQL Injection" in v for v in vuln_types)
        assert any("XSS" in v for v in vuln_types)
        assert any("Security Header" in v for v in vuln_types)

        tech_names = {t["name"] for t in data["technologies"]}
        assert "Nginx" in tech_names
        assert "PHP/8.2" in tech_names

        # Verify `vulnx report` reads from SQLite DB created by `vulnx scan`
        res_report = runner.invoke(
            app,
            ["report", "--format", "html", "--output", str(html_out)],
        )
        assert res_report.exit_code == 0, res_report.stdout
        assert html_out.exists()
        assert "VulnX CLI - Assessment Report" in html_out.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()


def test_scan_rejects_non_localhost_without_confirmation():
    res = runner.invoke(app, ["scan", "https://example.com/"])
    assert res.exit_code == 1
    assert "Otorisasi ditolak" in res.stdout
