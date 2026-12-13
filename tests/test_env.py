import importlib
import sys

import vulnx


def test_python_version():
    assert sys.version_info >= (3, 11), "Python 3.11+ diperlukan"


def test_package_metadata():
    assert vulnx.__app_name__ == "VulnX"
    assert vulnx.__version__ == "0.1.0"


def test_dependencies_importable():
    required_modules = [
        "httpx",
        "requests",
        "bs4",
        "typer",
        "rich",
        "colorama",
        "sqlite3",
    ]
    for mod in required_modules:
        imported = importlib.import_module(mod)
        assert imported is not None
