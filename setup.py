from setuptools import find_packages, setup

setup(
    name="vulnx",
    version="0.1.0",
    description="VulnX CLI - Web Vulnerability Assessment Framework",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "httpx>=0.27.0",
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.3",
        "typer>=0.12.0",
        "rich>=13.7.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "vulnx=vulnx.main:app",
        ],
    },
)
