import json

from vulnx.reporting.html_report import generate_html_report
from vulnx.reporting.json_report import generate_json_report
from vulnx.reporting.txt_report import generate_txt_report
from vulnx.utils.helpers import FindingRecord, ReportStore, ScanReportData


def _sample_report() -> ScanReportData:
    return ScanReportData(
        scan_id="scan001",
        target_url="http://127.0.0.1/dvwa/",
        technologies=[
            {
                "name": "PHP",
                "category": "Server Technology",
                "confidence": "High",
                "evidence": "Cookie: PHPSESSID",
            }
        ],
        findings=[
            FindingRecord(
                target_url="http://127.0.0.1/dvwa/sqli/?id=1",
                parameter="id",
                vulnerability_type="SQL Injection (error-based)",
                severity="High",
                confidence="High",
                evidence="Database error signature (MySQL)",
                http_info="GET | HTTP 500 | Input: '",
                recommendation="Gunakan prepared statements.",
            ),
            FindingRecord(
                target_url="http://127.0.0.1/dvwa/xss/?name=<script>",
                parameter="name",
                vulnerability_type="XSS (reflected / html)",
                severity="Medium",
                confidence="High",
                evidence="Marker ter-reflect tanpa encoding",
                http_info="GET | HTTP 200",
                recommendation="Terapkan HTML entity encoding.",
            ),
        ],
    )


def test_sqlite_report_store_roundtrip(tmp_path):
    db_file = tmp_path / "vulnx_test.db"
    store = ReportStore(db_file)
    original = _sample_report()
    store.save_scan(original)

    loaded = store.load_latest_scan()
    assert loaded is not None
    assert loaded.scan_id == "scan001"
    assert loaded.target_url == original.target_url
    assert len(loaded.findings) == 2
    assert loaded.severity_summary["High"] == 1
    assert loaded.severity_summary["Medium"] == 1


def test_generate_json_txt_html_reports(tmp_path):
    report = _sample_report()

    json_path = generate_json_report(report, tmp_path / "out.json")
    txt_path = generate_txt_report(report, tmp_path / "out.txt")
    html_path = generate_html_report(report, tmp_path / "out.html")

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["scan_id"] == "scan001"
    assert len(parsed["findings"]) == 2

    txt_content = txt_path.read_text(encoding="utf-8")
    assert "SQL Injection (error-based)" in txt_content
    assert "Gunakan prepared statements." in txt_content

    html_content = html_path.read_text(encoding="utf-8")
    assert "VulnX CLI - Assessment Report" in html_content
    # Ensure HTML escaping prevents raw <script> injection in report output
    assert "&lt;script&gt;" in html_content
