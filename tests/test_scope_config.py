import pytest

from vulnx.config import ScanConfig
from vulnx.core.scope import ScopeError, ScopeValidator


def test_scan_config_defaults_and_localhost():
    cfg = ScanConfig(target_url="http://127.0.0.1/dvwa/")
    assert cfg.safe_mode is True
    assert cfg.rate_limit == 5.0
    assert cfg.max_requests == 100
    assert cfg.allowed_domains == ["127.0.0.1"]
    assert cfg.is_localhost() is True


def test_scan_config_rejects_invalid_bounds():
    with pytest.raises(ValueError):
        ScanConfig(target_url="ftp://127.0.0.1/file")
    with pytest.raises(ValueError):
        ScanConfig(target_url="http://127.0.0.1/", rate_limit=100.0)
    with pytest.raises(ValueError):
        ScanConfig(target_url="http://127.0.0.1/", max_depth=0)


def test_scope_validator_domain_and_excluded_paths():
    validator = ScopeValidator(
        base_url="http://127.0.0.1/dvwa/",
        exclude_paths=["/dvwa/logout.php", "/admin"],
    )
    assert validator.is_in_scope("http://127.0.0.1/dvwa/vulnerabilities/sqli/") is True
    assert validator.is_in_scope("http://127.0.0.1/dvwa/logout.php") is False
    assert validator.is_in_scope("http://127.0.0.1/admin/users") is False
    assert validator.is_in_scope("https://evil.example.com/phish") is False
    assert validator.is_in_scope("javascript:alert(1)") is False


def test_scope_validator_subdomains_and_normalize():
    validator = ScopeValidator(
        base_url="https://app.example.local/",
        allowed_domains=["example.local"],
        allow_subdomains=True,
    )
    assert validator.is_in_scope("https://api.example.local/v1") is True
    normalized = validator.normalize_url("../login.php#top", "https://app.example.local/dir/page.php")
    assert normalized == "https://app.example.local/login.php"


def test_require_authorization_for_non_localhost():
    # Localhost allowed without flag by default
    ScopeValidator.require_authorization("http://127.0.0.1/dvwa/", confirmed=False)

    # Non-localhost requires explicit confirmation
    with pytest.raises(ScopeError):
        ScopeValidator.require_authorization("https://target.example.com/", confirmed=False)

    # Non-localhost passes when confirmed=True
    ScopeValidator.require_authorization("https://target.example.com/", confirmed=True)
