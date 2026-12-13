from colorama import just_fix_windows_console
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from vulnx import __app_name__, __version__

just_fix_windows_console()

ASCII_ART = r"""
 __     __    _       __  __
 \ \   / /   | |      \ \/ /
  \ \ / /   _| |_ __   \  / 
   \ V / | | | | '_ \  /  \ 
    \_/ \__,_|_|_| |_|/_/\_\
"""


def show_banner(console: Console) -> None:
    """Render the VulnX ASCII banner and authorization reminder."""
    art = Text(ASCII_ART.strip("\n"), style="bold cyan")
    subtitle = Text(
        f"\n{__app_name__} CLI v{__version__} - Web Vulnerability Assessment Framework\n"
        "Authorized testing only: localhost, lab targets (DVWA/bWAPP/Juice Shop), "
        "or explicit bug bounty scope.",
        style="dim white",
    )
    content = Text.assemble(art, "\n", subtitle)
    console.print(Panel(content, border_style="cyan", expand=False))
