from html import escape
from pathlib import Path

from vulnx.utils.helpers import ScanReportData


def generate_html_report(report: ScanReportData, output_path: str | Path) -> Path:
    """Write ScanReportData to a self-contained HTML report with escaped output."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    summary = report.severity_summary
    rows_html = []
    for f in report.findings:
        sev_cls = escape(f.severity.lower())
        rows_html.append(
            f"""
            <tr>
              <td><span class="badge badge-{sev_cls}">{escape(f.severity)}</span></td>
              <td>{escape(f.vulnerability_type)}</td>
              <td><code>{escape(f.parameter)}</code></td>
              <td>{escape(f.target_url)}</td>
              <td>{escape(f.confidence)}</td>
              <td>{escape(f.evidence)}<br><small>{escape(f.http_info)}</small></td>
              <td>{escape(f.recommendation)}</td>
            </tr>
            """
        )

    findings_block = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="7">Tidak ada temuan kerentanan.</td></tr>'
    )

    tech_items = "".join(
        f"<li><strong>{escape(t.get('name', ''))}</strong> "
        f"({escape(t.get('category', ''))}) - {escape(t.get('evidence', ''))}</li>"
        for t in report.technologies
    ) or "<li>Tidak ada teknologi teridentifikasi.</li>"

    html_content = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <title>VulnX Report - {escape(report.target_url)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
    .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{ background: #1e293b; color: #ffffff; }}
    .badge {{ padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 12px; color: #fff; }}
    .badge-critical {{ background: #991b1b; }}
    .badge-high {{ background: #dc2626; }}
    .badge-medium {{ background: #d97706; }}
    .badge-low {{ background: #2563eb; }}
    .badge-info {{ background: #475569; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>VulnX CLI - Assessment Report</h1>
    <p><strong>Scan ID:</strong> {escape(report.scan_id)} | <strong>Target:</strong> {escape(report.target_url)} | <strong>Generated:</strong> {escape(report.generated_at)}</p>
    <p><strong>Summary:</strong> Critical={summary['Critical']}, High={summary['High']}, Medium={summary['Medium']}, Low={summary['Low']}, Info={summary['Info']}</p>
  </div>
  <div class="card">
    <h2>Detected Technologies</h2>
    <ul>{tech_items}</ul>
  </div>
  <div class="card">
    <h2>Findings</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Vulnerability</th>
          <th>Parameter</th>
          <th>Target URL</th>
          <th>Confidence</th>
          <th>Evidence & HTTP Info</th>
          <th>Recommendation</th>
        </tr>
      </thead>
      <tbody>
        {findings_block}
      </tbody>
    </table>
  </div>
</body>
</html>
"""
    dest.write_text(html_content, encoding="utf-8")
    return dest
