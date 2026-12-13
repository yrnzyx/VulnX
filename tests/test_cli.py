from io import StringIO

from rich.console import Console
from typer.testing import CliRunner

from vulnx import __version__
from vulnx.banner import show_banner
from vulnx.cli import app

runner = CliRunner()


def test_banner_renders():
    buffer = StringIO()
    test_console = Console(file=buffer, force_terminal=False, width=100)
    show_banner(test_console)
    output = buffer.getvalue()
    assert f"v{__version__}" in output
    assert "Authorized testing only" in output


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("info", "crawl", "analyze", "sqli", "xss", "scan", "report"):
        assert cmd in result.stdout


def test_cli_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_cli_info():
    result = runner.invoke(app, ["info"])
    assert result.exit_code == 0
    assert "Framework & Environment Info" in result.stdout


def test_cli_subcommands_valid_target():
    target = "http://127.0.0.1/dvwa/"
    for args in (
        ["crawl", target],
        ["analyze", target],
        ["sqli", target, "--param", "id"],
        ["xss", target, "--param", "name"],
        ["scan", target],
        ["report", "--format", "html"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, f"Failed for {args}: {result.stdout}"


def test_cli_invalid_url_rejected():
    result = runner.invoke(app, ["scan", "not-a-valid-url"])
    assert result.exit_code != 0


def test_cli_invalid_report_format_rejected():
    result = runner.invoke(app, ["report", "--format", "pdf"])
    assert result.exit_code != 0
