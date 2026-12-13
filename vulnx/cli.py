from dataclasses import asdict
from enum import Enum
import platform
import sys
from typing import Optional
from urllib.parse import urlparse

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
import typer

from vulnx import __app_name__, __version__
from vulnx.banner import show_banner
from vulnx.config import ScanConfig
from vulnx.core.analyzer import HttpAnalyzer
from vulnx.core.crawler import WebCrawler
from vulnx.core.request import HttpClient, HttpRequestError
from vulnx.core.scope import ScopeError, ScopeValidator
from vulnx.reporting.html_report import generate_html_report
from vulnx.reporting.json_report import generate_json_report
from vulnx.reporting.txt_report import generate_txt_report
from vulnx.scanners.sqli import SQLiScanner
from vulnx.scanners.xss import XSSScanner
from vulnx.utils.helpers import (
    FindingRecord,
    ReportStore,
    ScanReportData,
    from_header_issue,
    from_sqli_finding,
    from_xss_finding,
)

console = Console()

app = typer.Typer(
    name="vulnx",
    help="VulnX CLI - Web Vulnerability Assessment Framework (Authorized Use Only).",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


class ReportFormat(str, Enum):
    JSON = "json"
    TXT = "txt"
    HTML = "html"


def _validate_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise typer.BadParameter(
            "URL harus menggunakan skema http:// atau https:// dan host yang valid."
        )
    return url.strip()


def _render_task_summary(command_name: str, details: dict[str, str]) -> None:
    table = Table(title=f"VulnX - {command_name} Configuration", border_style="blue")
    table.add_column("Parameter", style="bold cyan", no_wrap=True)
    table.add_column("Value", style="white")
    for key, value in details.items():
        table.add_row(key, value)
    console.print(table)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold cyan]{__app_name__}[/bold cyan] v{__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Tampilkan versi VulnX CLI.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """VulnX CLI root command."""


@app.command()
def info() -> None:
    """Tampilkan informasi framework, environment, dan status modul."""
    show_banner(console)
    table = Table(title="Framework & Environment Info", border_style="green")
    table.add_column("Component", style="bold cyan", no_wrap=True)
    table.add_column("Detail", style="white")
    table.add_row("Application", f"{__app_name__} v{__version__}")
    table.add_row("Python", sys.version.split()[0])
    table.add_row("Platform", platform.platform())
    table.add_row("Safe Mode", "Enabled (default)")
    table.add_row("CLI Parser", "Ready (Tahap 2)")
    table.add_row("Core & Scanners", "Pending Tahap 3-9")
    console.print(table)


@app.command()
def crawl(
    target: str = typer.Argument(..., help="Target URL dalam scope."),
    max_depth: int = typer.Option(2, "--max-depth", min=1, max=10, help="Kedalaman crawl."),
    max_requests: int = typer.Option(100, "--max-requests", min=1, max=5000, help="Batas total request."),
    rate_limit: float = typer.Option(5.0, "--rate-limit", min=0.1, max=50.0, help="Request per detik."),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0, help="Timeout request (detik)."),
) -> None:
    """Crawl halaman dalam scope untuk mengumpulkan URL dan parameter."""
    valid_url = _validate_url(target)
    show_banner(console)
    config = ScanConfig(
        target_url=valid_url,
        max_depth=max_depth,
        max_requests=max_requests,
        rate_limit=rate_limit,
        timeout=timeout,
    )
    _render_task_summary(
        "Crawl",
        {
            "Target": valid_url,
            "Max Depth": str(max_depth),
            "Max Requests": str(max_requests),
            "Rate Limit": f"{rate_limit} req/s",
            "Timeout": f"{timeout}s",
        },
    )
    scope = ScopeValidator(
        base_url=config.target_url,
        allowed_domains=config.allowed_domains,
        exclude_paths=config.exclude_paths,
        allow_subdomains=config.allow_subdomains,
    )
    with HttpClient(
        timeout=config.timeout,
        rate_limit=config.rate_limit,
        max_requests=config.max_requests,
        max_retries=1,
    ) as client:
        result = WebCrawler(config=config, client=client, scope=scope).crawl()

    summary = Table(title="Crawl Summary", border_style="green")
    summary.add_column("Metric", style="bold cyan")
    summary.add_column("Count", style="white")
    summary.add_row("Visited URLs", str(len(result.visited_urls)))
    summary.add_row("URLs with GET Params", str(len(result.discovered_params)))
    summary.add_row("Forms Discovered", str(len(result.forms)))
    summary.add_row("Errors", str(len(result.errors)))
    console.print(summary)
    if result.errors:
        console.print(f"[yellow]Catatan: {result.errors[0]}[/yellow]")


@app.command()
def analyze(
    target: str = typer.Argument(..., help="Target URL dalam scope."),
    rate_limit: float = typer.Option(5.0, "--rate-limit", min=0.1, max=50.0, help="Request per detik."),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0, help="Timeout request (detik)."),
) -> None:
    """Analisis HTTP headers, cookies, security headers, dan teknologi target."""
    valid_url = _validate_url(target)
    show_banner(console)
    _render_task_summary(
        "HTTP & Tech Analyzer",
        {
            "Target": valid_url,
            "Rate Limit": f"{rate_limit} req/s",
            "Timeout": f"{timeout}s",
        },
    )
    analyzer = HttpAnalyzer()
    try:
        with HttpClient(
            timeout=timeout, rate_limit=rate_limit, max_requests=5, max_retries=1
        ) as client:
            result = analyzer.analyze_url(valid_url, client)
    except HttpRequestError as exc:
        console.print(f"[yellow]Target tidak dapat dijangkau: {exc}[/yellow]")
        return

    meta_table = Table(title="HTTP Response Metadata", border_style="green")
    meta_table.add_column("Field", style="bold cyan")
    meta_table.add_column("Value", style="white")
    meta_table.add_row("Status Code", str(result.status_code))
    meta_table.add_row("Response Time", f"{result.elapsed_ms} ms")
    meta_table.add_row("Server", result.server or "-")
    meta_table.add_row("Content-Type", result.content_type or "-")
    meta_table.add_row("Content-Length", str(result.content_length))
    console.print(meta_table)

    if result.technologies:
        tech_table = Table(title="Detected Technologies", border_style="cyan")
        tech_table.add_column("Name", style="bold white")
        tech_table.add_column("Category", style="cyan")
        tech_table.add_column("Confidence", style="green")
        tech_table.add_column("Evidence", style="dim")
        for tech in result.technologies:
            tech_table.add_row(tech.name, tech.category, tech.confidence, tech.evidence)
        console.print(tech_table)

    if result.header_issues:
        hdr_table = Table(title="Security Header Findings", border_style="yellow")
        hdr_table.add_column("Header", style="bold yellow")
        hdr_table.add_column("Severity", style="white")
        hdr_table.add_column("Detail", style="white")
        for issue in result.header_issues:
            hdr_table.add_row(issue.header, issue.severity, issue.detail)
        console.print(hdr_table)


@app.command()
def sqli(
    target: str = typer.Argument(..., help="Target URL dalam scope."),
    param: Optional[str] = typer.Option(None, "--param", "-p", help="Nama parameter spesifik."),
    rate_limit: float = typer.Option(5.0, "--rate-limit", min=0.1, max=50.0, help="Request per detik."),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0, help="Timeout request (detik)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Konfirmasi eksplisit target berotorisasi."),
) -> None:
    """Jalankan modul deteksi SQL Injection non-destruktif."""
    valid_url = _validate_url(target)
    show_banner(console)
    config = ScanConfig(
        target_url=valid_url,
        rate_limit=rate_limit,
        timeout=timeout,
        authorized_confirmed=yes,
    )
    _render_task_summary(
        "SQLi Assessment",
        {
            "Target": valid_url,
            "Parameter": param or "Auto-discover",
            "Rate Limit": f"{rate_limit} req/s",
            "Timeout": f"{timeout}s",
            "Authorization Confirmed": str(yes),
        },
    )
    scope = ScopeValidator(
        base_url=config.target_url,
        allowed_domains=config.allowed_domains,
        exclude_paths=config.exclude_paths,
    )
    try:
        ScopeValidator.require_authorization(valid_url, confirmed=yes)
    except ScopeError as exc:
        console.print(f"[red]Otorisasi ditolak: {exc}[/red]")
        raise typer.Exit(code=1)

    target_params = [param] if param else None
    with HttpClient(
        timeout=config.timeout,
        rate_limit=config.rate_limit,
        max_requests=config.max_requests,
        max_retries=1,
    ) as client:
        findings = SQLiScanner(config=config, client=client, scope=scope).scan_url(
            valid_url, params=target_params
        )

    if not findings:
        console.print("[green]Tidak ditemukan indikasi SQL Injection pada parameter yang diuji.[/green]")
        return

    res_table = Table(title="SQLi Indicator Findings", border_style="red")
    res_table.add_column("Parameter", style="bold cyan")
    res_table.add_column("Technique", style="white")
    res_table.add_column("Confidence", style="yellow")
    res_table.add_column("Evidence", style="white")
    for f in findings:
        res_table.add_row(f.parameter, f.technique, f.confidence, f.evidence)
    console.print(res_table)


@app.command()
def xss(
    target: str = typer.Argument(..., help="Target URL dalam scope."),
    param: Optional[str] = typer.Option(None, "--param", "-p", help="Nama parameter spesifik."),
    rate_limit: float = typer.Option(5.0, "--rate-limit", min=0.1, max=50.0, help="Request per detik."),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0, help="Timeout request (detik)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Konfirmasi eksplisit target berotorisasi."),
) -> None:
    """Jalankan modul deteksi XSS non-destruktif."""
    valid_url = _validate_url(target)
    show_banner(console)
    config = ScanConfig(
        target_url=valid_url,
        rate_limit=rate_limit,
        timeout=timeout,
        authorized_confirmed=yes,
    )
    _render_task_summary(
        "XSS Assessment",
        {
            "Target": valid_url,
            "Parameter": param or "Auto-discover",
            "Rate Limit": f"{rate_limit} req/s",
            "Timeout": f"{timeout}s",
            "Authorization Confirmed": str(yes),
        },
    )
    scope = ScopeValidator(
        base_url=config.target_url,
        allowed_domains=config.allowed_domains,
        exclude_paths=config.exclude_paths,
    )
    try:
        ScopeValidator.require_authorization(valid_url, confirmed=yes)
    except ScopeError as exc:
        console.print(f"[red]Otorisasi ditolak: {exc}[/red]")
        raise typer.Exit(code=1)

    target_params = [param] if param else None
    with HttpClient(
        timeout=config.timeout,
        rate_limit=config.rate_limit,
        max_requests=config.max_requests,
        max_retries=1,
    ) as client:
        findings = XSSScanner(config=config, client=client, scope=scope).scan_url(
            valid_url, params=target_params
        )

    if not findings:
        console.print("[green]Tidak ditemukan indikasi XSS pada parameter yang diuji.[/green]")
        return

    res_table = Table(title="XSS Indicator Findings", border_style="yellow")
    res_table.add_column("Parameter", style="bold cyan")
    res_table.add_column("Type", style="white")
    res_table.add_column("Context", style="magenta")
    res_table.add_column("Confidence", style="yellow")
    res_table.add_column("Evidence", style="white")
    for f in findings:
        res_table.add_row(f.parameter, f.xss_type, f.context, f.confidence, f.evidence)
    console.print(res_table)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target URL dalam scope."),
    max_depth: int = typer.Option(2, "--max-depth", min=1, max=10, help="Kedalaman crawl."),
    max_requests: int = typer.Option(100, "--max-requests", min=1, max=5000, help="Batas total request."),
    rate_limit: float = typer.Option(5.0, "--rate-limit", min=0.1, max=50.0, help="Request per detik."),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0, help="Timeout request (detik)."),
    report_format: ReportFormat = typer.Option(
        ReportFormat.JSON, "--format", "-f", help="Format laporan output."
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Path file output laporan."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Konfirmasi eksplisit target berotorisasi."),
) -> None:
    """Jalankan full assessment pipeline (crawl, analyze, sqli, xss, report)."""
    valid_url = _validate_url(target)
    show_banner(console)
    config = ScanConfig(
        target_url=valid_url,
        max_depth=max_depth,
        max_requests=max_requests,
        rate_limit=rate_limit,
        timeout=timeout,
        authorized_confirmed=yes,
    )
    _render_task_summary(
        "Full Scan",
        {
            "Target": valid_url,
            "Max Depth": str(max_depth),
            "Max Requests": str(max_requests),
            "Rate Limit": f"{rate_limit} req/s",
            "Timeout": f"{timeout}s",
            "Report Format": report_format.value,
            "Output": output or f"reports/vulnx_report.{report_format.value}",
            "Authorization Confirmed": str(yes),
        },
    )

    try:
        ScopeValidator.require_authorization(valid_url, confirmed=yes)
    except ScopeError as exc:
        console.print(f"[red]Otorisasi ditolak: {exc}[/red]")
        raise typer.Exit(code=1)

    scope = ScopeValidator(
        base_url=config.target_url,
        allowed_domains=config.allowed_domains,
        exclude_paths=config.exclude_paths,
        allow_subdomains=config.allow_subdomains,
    )

    findings: list[FindingRecord] = []
    technologies: list[dict[str, str]] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Menjalankan assessment...", total=None)
        with HttpClient(
            timeout=config.timeout,
            rate_limit=config.rate_limit,
            max_requests=config.max_requests,
            max_retries=1,
        ) as client:
            progress.update(task, description="Crawling target...")
            crawl_result = WebCrawler(config=config, client=client, scope=scope).crawl()

            progress.update(task, description="Menganalisis HTTP & teknologi...")
            try:
                analysis = HttpAnalyzer().analyze_url(valid_url, client)
                technologies = [asdict(t) for t in analysis.technologies]
                for h_issue in analysis.header_issues:
                    findings.append(from_header_issue(valid_url, h_issue))
            except HttpRequestError:
                pass

            urls_to_test = list(crawl_result.discovered_params.keys())
            if valid_url not in urls_to_test:
                urls_to_test.insert(0, valid_url)

            sqli_scanner = SQLiScanner(config=config, client=client, scope=scope)
            xss_scanner = XSSScanner(config=config, client=client, scope=scope)

            progress.update(task, description="Memindai indikator SQLi & XSS...")
            for u in urls_to_test:
                for sqli_f in sqli_scanner.scan_url(u):
                    findings.append(from_sqli_finding(sqli_f))
                for xss_f in xss_scanner.scan_url(u):
                    findings.append(from_xss_finding(xss_f))

    report_data = ScanReportData(
        target_url=valid_url,
        technologies=technologies,
        findings=findings,
    )
    store = ReportStore(config.db_path)
    store.save_scan(report_data)

    out_path = output or f"reports/vulnx_report.{report_format.value}"
    if report_format == ReportFormat.JSON:
        saved = generate_json_report(report_data, out_path)
    elif report_format == ReportFormat.TXT:
        saved = generate_txt_report(report_data, out_path)
    else:
        saved = generate_html_report(report_data, out_path)

    summary = report_data.severity_summary
    sum_table = Table(title="Scan Summary", border_style="green")
    sum_table.add_column("Severity", style="bold cyan")
    sum_table.add_column("Count", style="white")
    for sev, cnt in summary.items():
        sum_table.add_row(sev, str(cnt))
    console.print(sum_table)
    console.print(f"[green]Laporan disimpan ke: {saved}[/green]")


@app.command()
def report(
    report_format: ReportFormat = typer.Option(
        ReportFormat.HTML, "--format", "-f", help="Format laporan (json, txt, html)."
    ),
    input_db: Optional[str] = typer.Option(None, "--input", "-i", help="Path database SQLite / hasil scan."),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Path file laporan output."),
) -> None:
    """Generate laporan hasil assessment."""
    show_banner(console)
    db_path = input_db or "reports/vulnx.db"
    out_path = output or f"reports/vulnx_report.{report_format.value}"
    _render_task_summary(
        "Report Generator",
        {
            "Format": report_format.value,
            "Input": db_path,
            "Output": out_path,
        },
    )
    store = ReportStore(db_path)
    latest = store.load_latest_scan()
    if latest is None:
        console.print("[yellow]Belum ada data scan di database SQLite. Jalankan 'vulnx scan' terlebih dahulu.[/yellow]")
        return

    if report_format == ReportFormat.JSON:
        saved = generate_json_report(latest, out_path)
    elif report_format == ReportFormat.TXT:
        saved = generate_txt_report(latest, out_path)
    else:
        saved = generate_html_report(latest, out_path)
    console.print(f"[green]Laporan berhasil dibuat: {saved}[/green]")
