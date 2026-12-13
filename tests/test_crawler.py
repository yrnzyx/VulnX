import httpx

from vulnx.config import ScanConfig
from vulnx.core.crawler import WebCrawler
from vulnx.core.request import HttpClient
from vulnx.core.scope import ScopeValidator


def test_crawler_discovers_links_params_and_forms_within_scope():
    pages = {
        "http://127.0.0.1/dvwa/": """
            <html>
              <body>
                <a href="/dvwa/search.php?q=test&sort=asc">Search</a>
                <a href="/dvwa/logout.php">Logout</a>
                <a href="https://external.example.com/">External</a>
                <form action="/dvwa/login.php" method="post">
                  <input type="text" name="username" value="" />
                  <input type="password" name="password" />
                </form>
              </body>
            </html>
        """,
        "http://127.0.0.1/dvwa/search.php?q=test&sort=asc": """
            <html>
              <body>
                <a href="/dvwa/item.php?id=1">Item 1</a>
              </body>
            </html>
        """,
        "http://127.0.0.1/dvwa/item.php?id=1": "<html><body>Item detail</body></html>",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        html = pages.get(str(request.url))
        if html is None:
            return httpx.Response(404, text="Not Found")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=html)

    config = ScanConfig(
        target_url="http://127.0.0.1/dvwa/",
        exclude_paths=["/dvwa/logout.php"],
        max_depth=2,
        max_requests=20,
        rate_limit=50.0,
    )
    scope = ScopeValidator(
        base_url=config.target_url,
        allowed_domains=config.allowed_domains,
        exclude_paths=config.exclude_paths,
    )
    transport = httpx.MockTransport(handler)

    with HttpClient(
        timeout=config.timeout,
        rate_limit=config.rate_limit,
        max_requests=config.max_requests,
        transport=transport,
    ) as client:
        crawler = WebCrawler(config=config, client=client, scope=scope)
        result = crawler.crawl()

    assert "http://127.0.0.1/dvwa/" in result.visited_urls
    assert "http://127.0.0.1/dvwa/search.php?q=test&sort=asc" in result.visited_urls
    assert "http://127.0.0.1/dvwa/item.php?id=1" in result.visited_urls
    assert "http://127.0.0.1/dvwa/logout.php" not in result.visited_urls
    assert "https://external.example.com/" not in result.visited_urls

    assert result.discovered_params["http://127.0.0.1/dvwa/search.php?q=test&sort=asc"] == ["q", "sort"]
    assert result.discovered_params["http://127.0.0.1/dvwa/item.php?id=1"] == ["id"]

    assert len(result.forms) == 1
    assert result.forms[0].action == "http://127.0.0.1/dvwa/login.php"
    assert result.forms[0].method == "POST"
    assert [inp["name"] for inp in result.forms[0].inputs] == ["username", "password"]


def test_crawler_respects_max_depth():
    pages = {
        "http://127.0.0.1/": '<a href="/lvl1">L1</a>',
        "http://127.0.0.1/lvl1": '<a href="/lvl2">L2</a>',
        "http://127.0.0.1/lvl2": "<p>Deep</p>",
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200, headers={"Content-Type": "text/html"}, text=pages.get(str(req.url), "")
        )
    )
    config = ScanConfig(target_url="http://127.0.0.1/", max_depth=1, rate_limit=50.0)
    scope = ScopeValidator(config.target_url)

    with HttpClient(rate_limit=50.0, max_requests=20, transport=transport) as client:
        result = WebCrawler(config, client, scope).crawl()

    assert "http://127.0.0.1/" in result.visited_urls
    assert "http://127.0.0.1/lvl1" in result.visited_urls
    assert "http://127.0.0.1/lvl2" not in result.visited_urls
