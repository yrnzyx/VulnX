import json
from pathlib import Path

from vulnx.utils.helpers import ScanReportData


def generate_json_report(report: ScanReportData, output_path: str | Path) -> Path:
    """Write ScanReportData to a formatted JSON file."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return dest
