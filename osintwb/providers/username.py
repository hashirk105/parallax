"""Username intelligence: public account existence checks and public profile APIs."""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from ..config import CACHE_DIR
from ..models import Confidence, Finding, Provenance, ProviderStatus, QueryType
from .base import KeySpec, OptionSpec, Outcome, Provider, ProviderFailure, RateLimited, RunContext

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
SAME_PERSON_NOTE = "A matching username on another site does not establish that the accounts belong to the same person."


# 13 ------------------------------------------------------------------------------------
class WhatsMyName(Provider):
    slug = "whatsmyname"
    name = "WhatsMyName"
    category = "username"
    description = "Checks ~700 public sites for an account with the username, using the community-maintained WhatsMyName detection dataset."
    query_types = (QueryType.USERNAME,)
    homepage = "https://github.com/WebBreacher/WhatsMyName"
    docs_url = "https://github.com/WebBreacher/WhatsMyName/wiki"
    integration = "Open dataset (CC BY-SA 4.0) + local async checker"
    free_tier = "Free"
    rate_limit = "Self-imposed concurrency; individual sites may throttle"
    default_confidence = Confidence.LOW
    timeout = 120
    options = (
        OptionSpec("concurrency", "Parallel site checks", 16),
        OptionSpec("site_timeout", "Per-site timeout (s)", 10),
        OptionSpec("skip_protected", "Skip bot-protected sites", True, "Sites behind Cloudflare/captcha usually give unknown results"),
        OptionSpec("categories", "Categories (optional)", "", "Comma-separated WMN categories, empty = all"),
        OptionSpec("refresh_days", "Dataset refresh (days)", 7),
    )
    limitations = (SAME_PERSON_NOTE,
                   "Detection relies on page text patterns that break when sites change; false positives and negatives occur.",
                   "Sites that block automated requests are reported as 'unknown', not 'absent'.")

    async def _dataset(self, ctx: RunContext) -> dict[str, Any]:
        path = CACHE_DIR / "wmn-data.json"
        max_age = float(self.opt(ctx, "refresh_days")) * 86400
        if path.exists() and time.time() - path.stat().st_mtime < max_age:
            return json.loads(path.read_text("utf-8"))
        try:
            resp = await self.request(ctx, "GET", WMN_URL)
            data = self.json_or_fail(resp)
            if "sites" not in data:
                raise ProviderFailure("Unexpected dataset format")
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), "utf-8")
            return data
        except Exception:
            if path.exists():  # stale cache is better than nothing
                return json.loads(path.read_text("utf-8"))
            raise

    async def _check(self, ctx: RunContext, site: dict[str, Any], sem: asyncio.Semaphore, tmo: float) -> tuple[str, dict[str, Any]]:
        account = ctx.query
        for ch in site.get("strip_bad_char", "") or "":
            account = account.replace(ch, "")
        url = site["uri_check"].replace("{account}", quote(account, safe=""))
        pretty = (site.get("uri_pretty") or site["uri_check"]).replace("{account}", quote(account, safe=""))
        headers = {"User-Agent": ctx.user_agent, **(site.get("headers") or {})}
        body = site.get("post_body")
        async with sem:
            try:
                if body:
                    resp = await ctx.client.post(url, content=body.replace("{account}", account), headers=headers,
                                                 timeout=tmo, follow_redirects=True)
                else:
                    resp = await ctx.client.get(url, headers=headers, timeout=tmo, follow_redirects=True)
            except httpx.HTTPError as exc:
                return "unknown", {"site": site["name"], "reason": type(exc).__name__}
        text = resp.text
        info = {"site": site["name"], "url": pretty, "category": site.get("cat"), "http_status": resp.status_code}
        if resp.status_code == site.get("e_code") and site.get("e_string", "") in text:
            return "hit", info
        if resp.status_code == site.get("m_code") and site.get("m_string", "") in text:
            return "miss", info
        return "unknown", {**info, "reason": "response matched neither pattern"}

    async def execute(self, ctx: RunContext) -> Outcome:
        data = await self._dataset(ctx)
        cats = {c.strip() for c in str(self.opt(ctx, "categories") or "").split(",") if c.strip()}
        protected = {"cloudflare", "captcha", "ddos-guard", "anubis"}
        sites = [s for s in data["sites"]
                 if s.get("valid", True) is not False
                 and (not cats or s.get("cat") in cats)
                 and not (self.opt(ctx, "skip_protected") and protected & set(s.get("protection", [])))]
        sem = asyncio.Semaphore(int(self.opt(ctx, "concurrency")))
        tmo = float(self.opt(ctx, "site_timeout"))
        results = await asyncio.gather(*(self._check(ctx, s, sem, tmo) for s in sites))
        hits = [i for st, i in results if st == "hit"]
        unknown = [i for st, i in results if st == "unknown"]
        findings = [Finding(category="account.possible", label=f"Account exists on {h['site']}", value=h["url"],
                            provider=self.slug, source_url=h["url"], provenance=Provenance.UNVERIFIED,
                            confidence=Confidence.LOW, note=SAME_PERSON_NOTE,
                            attributes={"site": h["site"], "site_category": h["category"]}) for h in hits]
        status = ProviderStatus.PARTIAL if unknown and len(unknown) > len(sites) * 0.25 else None
        return Outcome(
            findings=findings, source_urls=[h["url"] for h in hits], status=status,
            summary=f"{len(hits)} site(s) report an account named '{ctx.query}'; {len(unknown)} inconclusive of {len(sites)} checked",
            raw={"checked": len(sites), "hits": hits, "unknown": unknown[:200], "dataset_license": data.get("license")},
        )


# 14 ------------------------------------------------------------------------------------
class GitHubUser(Provider):
    slug = "github"
    name = "GitHub Users API"
    category = "username"
    description = "Public GitHub profile for an exact username: self-published name, bio, company, blog, repos, account age."
    query_types = (QueryType.USERNAME,)
    homepage = "https://github.com"
    docs_url = "https://docs.github.com/en/rest/users/users#get-a-user"
    free_tier = "Free"
    rate_limit = "60 requests/hour unauthenticated, 5,000/hour with a token"
    keys = (KeySpec("github_token", "GitHub token (optional)", "Fine-grained token with no scopes is enough", optional=True),)
    default_confidence = Confidence.HIGH

    async def execute(self, ctx: RunContext) -> Outcome:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tok = ctx.secret("github_token")
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        try:
            resp = await self.request(ctx, "GET", f"https://api.github.com/users/{quote(ctx.query)}", headers=headers)
        except ProviderFailure as exc:
            if "403" in str(exc):
                raise RateLimited("GitHub API rate limit reached (add a token for 5,000/hour)") from exc
            raise
        if resp is None:
            return Outcome(summary=f"No GitHub account named '{ctx.query}'")
        d = self.json_or_fail(resp)
        url = d.get("html_url")
        f = [self.finding("account.confirmed", "GitHub account", url, source_url=url,
                          note="Exact-username match on this platform only")]
        for k, label in (("name", "Display name (self-published)"), ("company", "Company (self-published)"),
                         ("blog", "Website (self-published)"), ("location", "Location (self-published)"),
                         ("bio", "Bio"), ("twitter_username", "Linked X/Twitter handle"),
                         ("public_repos", "Public repositories"), ("followers", "Followers"),
                         ("created_at", "Account created"), ("updated_at", "Profile last updated")):
            if d.get(k) not in (None, ""):
                f.append(self.finding("profile.attribute", label, d[k], source_url=url,
                                      confidence=Confidence.MEDIUM if "self-published" in label else Confidence.HIGH,
                                      note="Self-reported by the account holder; unverified" if "self-published" in label else None))
        return Outcome(findings=f, source_urls=[url], raw=d, summary=f"GitHub account {d.get('login')} found")


# 15 ------------------------------------------------------------------------------------
class GitLabUser(Provider):
    slug = "gitlab"
    name = "GitLab Users API"
    category = "username"
    description = "Public GitLab.com user lookup by exact username."
    query_types = (QueryType.USERNAME,)
    homepage = "https://gitlab.com"
    docs_url = "https://docs.gitlab.com/api/users/"
    free_tier = "Free"
    rate_limit = "GitLab.com unauthenticated API limits"
    default_confidence = Confidence.HIGH

    async def execute(self, ctx: RunContext) -> Outcome:
        resp = await self.request(ctx, "GET", "https://gitlab.com/api/v4/users", params={"username": ctx.query})
        d = self.json_or_fail(resp) if resp else []
        if not d:
            return Outcome(summary=f"No GitLab.com account named '{ctx.query}'")
        u = d[0]
        url = u.get("web_url")
        f = [self.finding("account.confirmed", "GitLab account", url, source_url=url,
                          note="Exact-username match on this platform only")]
        if u.get("name"):
            f.append(self.finding("profile.attribute", "Display name (self-published)", u["name"], source_url=url,
                                  confidence=Confidence.MEDIUM, note="Self-reported; unverified"))
        if u.get("state"):
            f.append(self.finding("profile.attribute", "Account state", u["state"], source_url=url))
        return Outcome(findings=f, source_urls=[url], raw=u, summary=f"GitLab account {u.get('username')} found")


# 16 ------------------------------------------------------------------------------------
class HackerNewsUser(Provider):
    slug = "hackernews"
    name = "Hacker News (Firebase API)"
    category = "username"
    description = "Official Hacker News API: account existence, creation date, karma and public 'about' text."
    query_types = (QueryType.USERNAME,)
    homepage = "https://news.ycombinator.com"
    docs_url = "https://github.com/HackerNews/API"
    free_tier = "Free"
    rate_limit = "No documented limit"
    default_confidence = Confidence.HIGH

    async def execute(self, ctx: RunContext) -> Outcome:
        resp = await self.request(ctx, "GET", f"https://hacker-news.firebaseio.com/v0/user/{quote(ctx.query)}.json")
        d = self.json_or_fail(resp) if resp else None
        if not d:
            return Outcome(summary=f"No Hacker News account '{ctx.query}' (HN usernames are case-sensitive)")
        url = f"https://news.ycombinator.com/user?id={quote(d['id'])}"
        created = datetime.fromtimestamp(d.get("created", 0), tz=timezone.utc).date().isoformat()
        f = [self.finding("account.confirmed", "Hacker News account", url, source_url=url),
             self.finding("profile.attribute", "Account created", created, source_url=url),
             self.finding("profile.attribute", "Karma", d.get("karma"), source_url=url),
             self.finding("profile.attribute", "Submissions/comments", len(d.get("submitted", [])), source_url=url)]
        if d.get("about"):
            f.append(self.finding("profile.attribute", "About (self-published)", d["about"][:800], source_url=url,
                                  confidence=Confidence.MEDIUM, note="Self-reported; unverified"))
        raw = {k: v for k, v in d.items() if k != "submitted"}
        return Outcome(findings=f, source_urls=[url], raw=raw, summary=f"Hacker News account {d['id']} found")


PROVIDERS = [WhatsMyName, GitHubUser, GitLabUser, HackerNewsUser]
