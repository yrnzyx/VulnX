from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

from vulnx.config import ScanConfig
from vulnx.core.request import HttpClient, HttpRequestError, MaxRequestsExceededError
from vulnx.core.scope import ScopeValidator


@dataclass(slots=True)
class DiscoveredForm:
    """Represents an HTML form and its input fields."""

    action: str
    method: str
    page_url: str
    inputs: list[dict[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class CrawlResult:
    """Aggregated output of WebCrawler."""

    start_url: str
    visited_urls: list[str] = field(default_factory=list)
    discovered_params: dict[str, list[str]] = field(default_factory=dict)
    forms: list[DiscoveredForm] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class WebCrawler:
    """Breadth-first in-scope web crawler and parameter/form discovery engine."""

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
    def extract_query_params(url: str) -> list[str]:
        parsed = urlparse(url)
        if not parsed.query:
            return []
        return sorted(parse_qs(parsed.query, keep_blank_values=True).keys())

    def _extract_links(self, soup: BeautifulSoup, current_url: str) -> list[str]:
        candidates: list[str] = []
        for tag, attr in (
            ("a", "href"),
            ("area", "href"),
            ("iframe", "src"),
            ("frame", "src"),
        ):
            for el in soup.find_all(tag):
                val = el.get(attr)
                if isinstance(val, str) and val.strip():
                    normalized = self.scope.normalize_url(val, current_url=current_url)
                    if self.scope.is_in_scope(normalized):
                        candidates.append(normalized)
        return candidates

    def _extract_forms(self, soup: BeautifulSoup, current_url: str) -> list[DiscoveredForm]:
        forms: list[DiscoveredForm] = []
        for form_el in soup.find_all("form"):
            raw_action = form_el.get("action")
            action_str = raw_action if isinstance(raw_action, str) and raw_action.strip() else current_url
            action_url = self.scope.normalize_url(action_str, current_url=current_url)
            if not self.scope.is_in_scope(action_url):
                continue

            raw_method = form_el.get("method")
            method = raw_method.strip().upper() if isinstance(raw_method, str) and raw_method.strip() else "GET"

            inputs: list[dict[str, str]] = []
            for field_el in form_el.find_all(["input", "textarea", "select"]):
                name = field_el.get("name")
                if not isinstance(name, str) or not name.strip():
                    continue
                field_type = field_el.get("type")
                inputs.append(
                    {
                        "name": name.strip(),
                        "type": str(field_type).strip().lower() if field_type else field_el.name,
                        "value": str(field_el.get("value") or ""),
                    }
                )

            forms.append(
                DiscoveredForm(
                    action=action_url,
                    method=method,
                    page_url=current_url,
                    inputs=inputs,
                )
            )
        return forms

    def crawl(self) -> CrawlResult:
        start = self.scope.validate_or_raise(self.config.target_url)
        result = CrawlResult(start_url=start)

        visited: set[str] = set()
        queued: set[str] = {start}
        queue: deque[tuple[str, int]] = deque([(start, 0)])

        while queue:
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            if depth > self.config.max_depth:
                continue

            visited.add(current_url)
            params = self.extract_query_params(current_url)
            if params:
                result.discovered_params[current_url] = params

            try:
                response = self.client.get(current_url)
            except MaxRequestsExceededError as exc:
                result.errors.append(str(exc))
                break
            except HttpRequestError as exc:
                result.errors.append(str(exc))
                continue

            result.visited_urls.append(current_url)

            # Capture any redirect destination params if still in scope
            if response.url != current_url and self.scope.is_in_scope(response.url):
                redir_params = self.extract_query_params(response.url)
                if redir_params:
                    result.discovered_params[response.url] = redir_params

            ctype = response.content_type.lower()
            if ctype and "html" not in ctype and "xhtml" not in ctype:
                continue

            soup = BeautifulSoup(response.text, "html.parser")
            result.forms.extend(self._extract_forms(soup, current_url))

            if depth < self.config.max_depth:
                for link in self._extract_links(soup, current_url):
                    link_params = self.extract_query_params(link)
                    if link_params:
                        result.discovered_params[link] = link_params
                    if link not in visited and link not in queued:
                        queued.add(link)
                        queue.append((link, depth + 1))

        return result
