"""Search-engine and public-web providers. They return indexed references; they never fetch or scrape pages."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote_plus

from ..models import Confidence, Finding, Provenance, QueryType
from .base import KeySpec, OptionSpec, Outcome, Provider, ProviderFailure, RunContext, Unavailable

ALL_TYPES = (QueryType.PHONE, QueryType.USERNAME, QueryType.EMAIL, QueryType.NAME, QueryType.DOMAIN)


def build_query(ctx: RunContext) -> str:
    qt = ctx.query_type
    if qt == QueryType.PHONE:
        v = ctx.variants[:3]
        return " OR ".join(f'"{x}"' for x in v)
    if qt == QueryType.DOMAIN:
        return f'"{ctx.query}" -site:{ctx.query}'
    return f'"{ctx.query}"'


def _match(ctx: RunContext, text: str) -> bool:
    if not text:
        return False
    if ctx.query_type == QueryType.PHONE:
        digits = re.sub(r"\D", "", text)
        nat = ctx.phone.get("national_number", "")
        return bool(nat) and nat in digits
    return ctx.query.lower() in text.lower()


def web_findings(p: Provider, ctx: RunContext, items: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for it in items:
        url = it.get("url")
        if not url or url in seen:
            continue
        seen.add(url)
        title = (it.get("title") or url)[:300]
        snippet = re.sub(r"<[^>]+>", "", it.get("snippet") or "")[:600]
        matched = _match(ctx, f"{title} {snippet}")
        out.append(Finding(
            category="web.reference", label=title, value=url, provider=p.slug, source_url=url,
            provenance=Provenance.PROVIDER_REPORTED if matched else Provenance.UNVERIFIED,
            confidence=Confidence.MEDIUM if matched else Confidence.LOW,
            note=("Identifier appears in title/snippet" if matched else "Identifier not visible in snippet; review manually"),
            attributes={"snippet": snippet, "identifier_in_snippet": matched, "engine": p.name,
                        **({"date": it["date"]} if it.get("date") else {})},
        ))
    return out


# 8 -------------------------------------------------------------------------------------
class BraveSearch(Provider):
    slug = "brave_search"
    name = "Brave Search API"
    category = "search"
    description = "Independent web index. Finds publicly indexed pages mentioning the identifier."
    query_types = ALL_TYPES
    homepage = "https://brave.com/search/api/"
    docs_url = "https://api-dashboard.search.brave.com/app/documentation/web-search/get-started"
    free_tier = "Free credits monthly (see plan page)"
    rate_limit = "Plan-dependent queries/second and per month"
    keys = (KeySpec("brave_api_key", "Brave Search subscription token"),)
    options = (OptionSpec("count", "Results", 20, "1-20"),)
    default_confidence = Confidence.LOW

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "brave_api_key")
        q = build_query(ctx)
        resp = await self.request(ctx, "GET", "https://api.search.brave.com/res/v1/web/search",
                                  params={"q": q, "count": min(int(self.opt(ctx, "count")), 20)},
                                  headers={"X-Subscription-Token": key})
        d = self.json_or_fail(resp) if resp else {}
        items = [{"url": r.get("url"), "title": r.get("title"), "snippet": r.get("description"), "date": r.get("age")}
                 for r in (d.get("web") or {}).get("results", [])]
        f = web_findings(self, ctx, items)
        return Outcome(findings=f, source_urls=[x.value for x in f], raw={"query": q, "results": items},
                       summary=f"{len(f)} indexed reference(s) for {q}")


# 9 -------------------------------------------------------------------------------------
class TavilySearch(Provider):
    slug = "tavily"
    name = "Tavily Search API"
    category = "search"
    description = "Web search API returning ranked results with content snippets."
    query_types = ALL_TYPES
    homepage = "https://tavily.com"
    docs_url = "https://docs.tavily.com/documentation/api-reference/endpoint/search"
    free_tier = "1,000 free API credits / month"
    rate_limit = "Plan-dependent"
    keys = (KeySpec("tavily_api_key", "Tavily API key (tvly-...)"),)
    options = (OptionSpec("max_results", "Results", 15, "1-20"),
               OptionSpec("search_depth", "Search depth", "basic", choices=["basic", "advanced"]))
    default_confidence = Confidence.LOW

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "tavily_api_key")
        q = build_query(ctx)
        resp = await self.request(ctx, "POST", "https://api.tavily.com/search",
                                  json={"query": q, "max_results": min(int(self.opt(ctx, "max_results")), 20),
                                        "search_depth": self.opt(ctx, "search_depth")},
                                  headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
        d = self.json_or_fail(resp) if resp else {}
        items = [{"url": r.get("url"), "title": r.get("title"), "snippet": r.get("content")} for r in d.get("results", [])]
        f = web_findings(self, ctx, items)
        return Outcome(findings=f, source_urls=[x.value for x in f], raw={"query": q, "results": items},
                       summary=f"{len(f)} indexed reference(s) for {q}")


# 10 ------------------------------------------------------------------------------------
class SerpApi(Provider):
    slug = "serpapi"
    name = "SerpApi (Google results)"
    category = "search"
    description = "Structured Google (or other engine) results via SerpApi."
    query_types = ALL_TYPES
    homepage = "https://serpapi.com"
    docs_url = "https://serpapi.com/search-api"
    free_tier = "Free plan with a small monthly search allowance"
    rate_limit = "Monthly searches per plan"
    keys = (KeySpec("serpapi_api_key", "SerpApi API key"),)
    options = (OptionSpec("engine", "Engine", "google", choices=["google", "bing", "duckduckgo", "yandex"]),
               OptionSpec("num", "Results", 20, "Google: up to 100"))
    default_confidence = Confidence.LOW

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "serpapi_api_key")
        q = build_query(ctx)
        engine = self.opt(ctx, "engine")
        params = {"engine": engine, "api_key": key, ("text" if engine == "yandex" else "q"): q}
        if engine == "google":
            params["num"] = int(self.opt(ctx, "num"))
        resp = await self.request(ctx, "GET", "https://serpapi.com/search.json", params=params)
        d = self.json_or_fail(resp) if resp else {}
        if d.get("error") and "hasn't returned any results" not in d["error"]:
            raise ProviderFailure(d["error"])
        items = [{"url": r.get("link"), "title": r.get("title"), "snippet": r.get("snippet"), "date": r.get("date")}
                 for r in d.get("organic_results", [])]
        f = web_findings(self, ctx, items)
        return Outcome(findings=f, source_urls=[x.value for x in f], raw={"query": q, "engine": engine, "results": items},
                       summary=f"{len(f)} {engine} result(s) for {q}")


# 11 ------------------------------------------------------------------------------------
class SearXNG(Provider):
    slug = "searxng"
    name = "SearXNG (self-hosted metasearch)"
    category = "search"
    description = "Open-source metasearch engine aggregating many engines. Point it at your own instance with JSON output enabled."
    query_types = ALL_TYPES
    homepage = "https://github.com/searxng/searxng"
    docs_url = "https://docs.searxng.org/dev/search_api.html"
    integration = "Self-hosted REST (format=json)"
    free_tier = "Free, open source (AGPL-3.0)"
    rate_limit = "Instance-defined; upstream engines may throttle"
    default_enabled = False
    options = (OptionSpec("base_url", "Instance URL", "http://127.0.0.1:8888",
                          "Enable 'json' under search.formats in settings.yml"),
               OptionSpec("engines", "Engines (optional)", "", "Comma-separated, empty = instance default"))
    default_confidence = Confidence.LOW

    async def execute(self, ctx: RunContext) -> Outcome:
        base = str(self.opt(ctx, "base_url")).rstrip("/")
        q = build_query(ctx)
        params: dict[str, Any] = {"q": q, "format": "json"}
        if self.opt(ctx, "engines"):
            params["engines"] = self.opt(ctx, "engines")
        try:
            resp = await self.request(ctx, "GET", f"{base}/search", params=params)
        except ProviderFailure as exc:
            if "403" in str(exc):
                raise ProviderFailure("Instance refused JSON format (enable 'json' in search.formats)") from exc
            raise
        except Unavailable as exc:
            raise Unavailable(f"SearXNG not reachable at {base}") from exc
        d = self.json_or_fail(resp) if resp else {}
        items = [{"url": r.get("url"), "title": r.get("title"), "snippet": r.get("content"),
                  "date": r.get("publishedDate")} for r in d.get("results", [])]
        f = web_findings(self, ctx, items)
        lim = [f"Unresponsive engines: {', '.join(str(e[0]) for e in d.get('unresponsive_engines', []))}"] \
            if d.get("unresponsive_engines") else []
        return Outcome(findings=f, source_urls=[x.value for x in f], raw={"query": q, "results": items},
                       limitations=lim, summary=f"{len(f)} result(s) for {q}")


# 12 ------------------------------------------------------------------------------------
class DorkBuilder(Provider):
    slug = "dork_builder"
    name = "Search pivot builder (offline)"
    category = "search"
    description = "Generates search-engine operator queries and pivot links for manual review. Performs no requests."
    query_types = ALL_TYPES
    homepage = "https://www.exploit-db.com/google-hacking-database"
    integration = "Local generator"
    free_tier = "Free"
    rate_limit = "None"
    output_format = "URLs"
    default_confidence = Confidence.NA
    limitations = ("Pivots are leads for manual review, not findings.",)

    ENGINES = {
        "Google": "https://www.google.com/search?q={q}",
        "Bing": "https://www.bing.com/search?q={q}",
        "DuckDuckGo": "https://duckduckgo.com/?q={q}",
        "Yandex": "https://yandex.com/search/?text={q}",
    }

    def _queries(self, ctx: RunContext) -> list[tuple[str, str]]:
        q = ctx.query
        qt = ctx.query_type
        if qt == QueryType.PHONE:
            v = ctx.variants
            exact = " OR ".join(f'"{x}"' for x in v[:3])
            return [
                ("Exact formats", exact),
                ("Documents", f"({exact}) (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:csv)"),
                ("Business listings", f"({exact}) (contact OR company OR office OR store)"),
                ("Spam / reputation reports", f"({exact}) (spam OR scam OR complaint OR \"who called\")"),
                ("Classifieds & forums", f"({exact}) (forum OR classified OR listing)"),
            ]
        if qt == QueryType.USERNAME:
            return [
                ("Exact username", f'"{q}"'),
                ("Profile pages", f'"{q}" (profile OR user OR member)'),
                ("Code hosting", f'"{q}" (site:github.com OR site:gitlab.com OR site:bitbucket.org)'),
                ("Paste sites", f'"{q}" (site:pastebin.com OR site:gist.github.com)'),
            ]
        if qt == QueryType.EMAIL:
            dom = q.split("@", 1)[1]
            return [
                ("Exact address", f'"{q}"'),
                ("Documents", f'"{q}" (filetype:pdf OR filetype:doc OR filetype:xls)'),
                ("Same-domain addresses", f'"@{dom}"'),
                ("Paste sites", f'"{q}" (site:pastebin.com OR site:gist.github.com)'),
            ]
        if qt == QueryType.DOMAIN:
            return [
                ("Indexed pages", f"site:{q}"),
                ("Exposed documents", f"site:{q} (filetype:pdf OR filetype:docx OR filetype:xlsx)"),
                ("External mentions", f'"{q}" -site:{q}'),
                ("Subdomains", f"site:*.{q} -site:www.{q}"),
            ]
        return [  # NAME
            ("Exact name", f'"{q}"'),
            ("Professional context", f'"{q}" (company OR director OR founder OR author OR speaker)'),
            ("Publications", f'"{q}" (filetype:pdf OR site:scholar.google.com OR site:researchgate.net)'),
            ("News", f'"{q}" (news OR interview OR press)'),
        ]

    async def execute(self, ctx: RunContext) -> Outcome:
        findings: list[Finding] = []
        for label, query in self._queries(ctx):
            for eng, tmpl in self.ENGINES.items():
                url = tmpl.format(q=quote_plus(query))
                findings.append(self.finding("search.pivot", f"{label} — {eng}", query, source_url=url,
                                             provenance=Provenance.ANALYTICAL, confidence=Confidence.NA,
                                             note="Manual review pivot", attributes={"engine": eng}))
        return Outcome(findings=findings, summary=f"Generated {len(findings)} pivot links", confidence=Confidence.NA)


PROVIDERS = [BraveSearch, TavilySearch, SerpApi, SearXNG, DorkBuilder]
