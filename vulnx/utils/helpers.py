from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Optional
import uuid

from vulnx.scanners.headers import HeaderIssue
from vulnx.scanners.sqli import SQLiFinding
from vulnx.scanners.xss import XSSFinding


@dataclass(slots=True)
class FindingRecord:
    """Normalized vulnerability or security finding for storage and reporting."""

    target_url: str
    parameter: str
    vulnerability_type: str
    severity: str
    confidence: str
    evidence: str
    http_info: str
    recommendation: str


@dataclass(slots=True)
class ScanReportData:
    """Complete scan result payload for SQLite and report generators."""

    target_url: str
    scan_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    technologies: list[dict[str, str]] = field(default_factory=list)
    findings: list[FindingRecord] = field(default_factory=list)

    @property
    def severity_summary(self) -> dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for item in self.findings:
            key = item.severity if item.severity in counts else "Info"
            counts[key] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target_url": self.target_url,
            "generated_at": self.generated_at,
            "summary": self.severity_summary,
            "technologies": self.technologies,
            "findings": [asdict(f) for f in self.findings],
        }


def from_sqli_finding(f: SQLiFinding) -> FindingRecord:
    return FindingRecord(
        target_url=f.url,
        parameter=f.parameter,
        vulnerability_type=f"SQL Injection ({f.technique})",
        severity=f.severity,
        confidence=f.confidence,
        evidence=f.evidence,
        http_info=f"{f.method} | HTTP {f.status_code} | Input: {f.test_input}",
        recommendation=f.recommendation,
    )


def from_xss_finding(f: XSSFinding) -> FindingRecord:
    return FindingRecord(
        target_url=f.url,
        parameter=f.parameter,
        vulnerability_type=f"XSS ({f.xss_type} / {f.context})",
        severity=f.severity,
        confidence=f.confidence,
        evidence=f.evidence,
        http_info=f"{f.method} | HTTP {f.status_code} | Input: {f.test_input}",
        recommendation=f.recommendation,
    )


def from_header_issue(url: str, issue: HeaderIssue) -> FindingRecord:
    return FindingRecord(
        target_url=url,
        parameter=issue.header,
        vulnerability_type=f"Security Header ({issue.status})",
        severity=issue.severity,
        confidence="High",
        evidence=issue.detail,
        http_info="HTTP Response Header",
        recommendation=issue.recommendation,
    )


class ReportStore:
    """SQLite persistence layer for VulnX scan results."""

    def __init__(self, db_path: str | Path = "reports/vulnx.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    technologies_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    parameter TEXT NOT NULL,
                    vulnerability_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    http_info TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
                """
            )

    def save_scan(self, report: ScanReportData) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (scan_id, target_url, generated_at, technologies_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.target_url,
                    report.generated_at,
                    json.dumps(report.technologies),
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (report.scan_id,))
            conn.executemany(
                """
                INSERT INTO findings (
                    scan_id, target_url, parameter, vulnerability_type,
                    severity, confidence, evidence, http_info, recommendation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        report.scan_id,
                        f.target_url,
                        f.parameter,
                        f.vulnerability_type,
                        f.severity,
                        f.confidence,
                        f.evidence,
                        f.http_info,
                        f.recommendation,
                    )
                    for f in report.findings
                ],
            )

    def load_latest_scan(self) -> Optional[ScanReportData]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT scan_id, target_url, generated_at, technologies_json FROM scans ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            finding_rows = conn.execute(
                """
                SELECT target_url, parameter, vulnerability_type, severity,
                       confidence, evidence, http_info, recommendation
                FROM findings WHERE scan_id = ?
                """,
                (row["scan_id"],),
            ).fetchall()

        return ScanReportData(
            scan_id=row["scan_id"],
            target_url=row["target_url"],
            generated_at=row["generated_at"],
            technologies=json.loads(row["technologies_json"]),
            findings=[FindingRecord(**dict(fr)) for fr in finding_rows],
        )
