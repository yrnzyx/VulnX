from dataclasses import dataclass
from difflib import SequenceMatcher
import re
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from vulnx.config import ScanConfig
from vulnx.core.request import HttpClient, HttpRequestError, MaxRequestsExceededError
from vulnx.core.response import HttpResponse
from vulnx.core.scope import ScopeValidator


@dataclass(slots=True)
class SQLiFinding:
    """Represents a non-destructive SQL Injection indicator finding."""

    url: str
    parameter: str
    method: str
    technique: str
    test_input: str
    dbms_hint: Optional[str]
    severity: str
    confidence: str
    evidence: str
    status_code: int
    recommendation: str = (
        "Gunakan parameterized queries / prepared statements serta validasi tipe input di sisi server."
    )


class SQLiScanner:
    """Non-destructive SQL Injection indicator scanner (error-based & differential)."""

    ERROR_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
        ("MySQL", re.compile(r"you have an error in your sql syntax|warning:\s*mysql|mysqli_|sqlstate\[42000\]", re.I)),
        ("PostgreSQL", re.compile(r"postgresql.*error|pg_query\(\):|unterminated quoted string at or near", re.I)),
        ("MSSQL", re.compile(r"unclosed quotation mark after the character string|microsoft ole db provider for sql server|odbc sql server driver", re.I)),
        ("Oracle", re.compile(r"ora-\d{5}|quoted string not properly terminated", re.I)),
        ("SQLite", re.compile(r"sqlite3\.operationalerror|sqlite/jdbcdriver|unrecognized token:", re.I)),
    ]

    BOUNDARY_PROBES: tuple[str, ...] = ("'", '"')
    DIFFERENTIAL_PAIR: tuple[str, str] = ("1' AND '1'='1", "1' AND '1'='2")

    def __init__(
        self,
        config: ScanConfig,
        client: HttpClient,
        scope: ScopeValidator,
    ) -> None:
        self.config = config
        self.client = client
        self.scope = scope

    @staticmethod
    def extract_params(url: str) -> list[str]:
        parsed = urlparse(url)
        if not parsed.query:
            return []
        return list(parse_qs(parsed.query, keep_blank_values=True).keys())

    @staticmethod
    def build_injected_url(url: str, param: str, value: str) -> str:
        parsed = urlparse(url)
        query_dict = parse_qs(parsed.query, keep_blank_values=True)
        query_dict[param] = [value]
        new_query = urlencode(query_dict, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    @classmethod
    def match_sql_error(cls, text: str) -> Optional[tuple[str, str]]:
        for dbms, pattern in cls.ERROR_SIGNATURES:
            match = pattern.search(text)
            if match:
                return dbms, match.group(0)
        return None

    @staticmethod
    def similarity_ratio(a: str, b: str) -> float:
        if not a and not b:
            return 1.0
        return SequenceMatcher(None, a[:4000], b[:4000]).ratio()

    def _safe_get(self, url: str) -> Optional[HttpResponse]:
        try:
            return self.client.get(url)
        except (HttpRequestError, MaxRequestsExceededError):
            return None

    def scan_url(
        self, url: str, params: Optional[list[str]] = None
    ) -> list[SQLiFinding]:
        self.scope.validate_or_raise(url)
        ScopeValidator.require_authorization(
            url, confirmed=self.config.authorized_confirmed
        )

        target_params = params if params is not None else self.extract_params(url)
        if not target_params:
            return []

        baseline = self._safe_get(url)
        if baseline is None:
            return []

        baseline_err = self.match_sql_error(baseline.text)
        findings: list[SQLiFinding] = []

        for param in target_params:
            found_error = False
            for probe in self.BOUNDARY_PROBES:
                test_url = self.build_injected_url(url, param, probe)
                resp = self._safe_get(test_url)
                if resp is None:
                    continue

                err_match = self.match_sql_error(resp.text)
                if err_match and err_match != baseline_err:
                    dbms, snippet = err_match
                    findings.append(
                        SQLiFinding(
                            url=url,
                            parameter=param,
                            method="GET",
                            technique="error-based",
                            test_input=probe,
                            dbms_hint=dbms,
                            severity="High",
                            confidence="High",
                            evidence=f"Database error signature ({dbms}): '{snippet}'",
                            status_code=resp.status_code,
                        )
                    )
                    found_error = True
                    break

            if found_error:
                continue

            # Differential response analysis
            true_probe, false_probe = self.DIFFERENTIAL_PAIR
            true_resp = self._safe_get(self.build_injected_url(url, param, true_probe))
            false_resp = self._safe_get(self.build_injected_url(url, param, false_probe))
            if true_resp is None or false_resp is None:
                continue

            sim_true = self.similarity_ratio(baseline.text, true_resp.text)
            sim_false = self.similarity_ratio(baseline.text, false_resp.text)

            if (
                true_resp.status_code == baseline.status_code
                and sim_true >= 0.90
                and (false_resp.status_code != baseline.status_code or sim_false < 0.75)
            ):
                findings.append(
                    SQLiFinding(
                        url=url,
                        parameter=param,
                        method="GET",
                        technique="differential-response",
                        test_input=f"{true_probe} vs {false_probe}",
                        dbms_hint=None,
                        severity="High",
                        confidence="Medium",
                        evidence=(
                            f"Perubahan respons signifikan: true_sim={sim_true:.2f}, "
                            f"false_sim={sim_false:.2f}, status={true_resp.status_code}/{false_resp.status_code}"
                        ),
                        status_code=false_resp.status_code,
                    )
                )

        return findings
