from colorama import just_fix_windows_console

from vulnx.cli import app


def main() -> None:
    just_fix_windows_console()
    app()


if __name__ == "__main__":
    main()
