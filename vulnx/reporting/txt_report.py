from pathlib import Path

from vulnx.utils.helpers import ScanReportData


def generate_txt_report(report: ScanReportData, output_path: str | Path) -> Path:
    """Write ScanReportData to a human-readable plain text report."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = [
        "============================================================",
        "VulnX CLI - Web Vulnerability Assessment Report",
        "============================================================",
        f"Scan ID      : {report.scan_id}",
        f"Target URL   : {report.target_url}",
        f"Generated At : {report.generated_at}",
        f"Summary      : {report.severity_summary}",
        "",
        "--- Detected Technologies ---",
    ]
    if report.technologies:
        for tech in report.technologies:
            lines.append(
                f"- {tech.get('name')} ({tech.get('category')}) | Confidence: {tech.get('confidence')} | {tech.get('evidence')}"
            )
    else:
        lines.append("- None detected")

    lines.extend(["", "--- Findings ---"])
    if not report.findings:
        lines.append("No findings recorded.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.extend(
                [
                    f"[{idx}] {f.vulnerability_type} ({f.severity} / Confidence: {f.confidence})",
                    f"    Target URL     : {f.target_url}",
                    f"    Parameter      : {f.parameter}",
                    f"    HTTP Info      : {f.http_info}",
                    f"    Evidence       : {f.evidence}",
                    f"    Recommendation : {f.recommendation}",
                    "",
                ]
            )

    dest.write_text("\n".join(lines), encoding="utf-8")
    return dest
