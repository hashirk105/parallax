"""Contextual / verification sources: web archive history and corporate registers."""
from __future__ import annotations

from ..models import Confidence, Finding, Provenance, QueryType
from .base import KeySpec, OptionSpec, Outcome, Provider, RunContext


def _ts(ts: str) -> str:
    return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}" if ts and len(ts) >= 12 else ts


# 19 ------------------------------------------------------------------------------------
class WaybackMachine(Provider):
    slug = "wayback"
    name = "Internet Archive Wayback CDX"
    category = "context"
    description = "Archive history for a domain: first/latest capture and a sample of archived URLs, useful for corroborating when content existed."
    query_types = (QueryType.DOMAIN,)
    homepage = "https://web.archive.org"
    docs_url = "https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server"
    free_tier = "Free"
    rate_limit = "Undocumented; heavy use is throttled"
    timeout = 45
    default_confidence = Confidence.HIGH
    options = (OptionSpec("sample", "Archived URLs to list", 50),)
    limitations = ("Coverage is incomplete; absence from the archive proves nothing.",)

    async def execute(self, ctx: RunContext) -> Outcome:
        cdx = "https://web.archive.org/cdx/search/cdx"
        first = await self.request(ctx, "GET", cdx, params={"url": ctx.query, "output": "json", "limit": 1,
                                                            "fl": "timestamp,original,statuscode"})
        rows = (self.json_or_fail(first) if first and first.text.strip() else [])[1:]
        if not rows:
            return Outcome(summary=f"No Wayback captures for {ctx.query}")
        last = await self.request(ctx, "GET", cdx, params={"url": ctx.query, "output": "json", "limit": -1,
                                                           "fl": "timestamp,original,statuscode"})
        last_rows = (self.json_or_fail(last) if last and last.text.strip() else [])[1:]
        sample = await self.request(ctx, "GET", cdx, params={
            "url": f"{ctx.query}/*", "output": "json", "collapse": "urlkey", "limit": int(self.opt(ctx, "sample")),
            "fl": "timestamp,original,statuscode,mimetype", "filter": "statuscode:200"})
        sample_rows = (self.json_or_fail(sample) if sample and sample.text.strip() else [])[1:]
        f: list[Finding] = []
        ts, orig, _ = rows[0]
        f.append(self.finding("archive.first_capture", "First archived capture", _ts(ts),
                              source_url=f"https://web.archive.org/web/{ts}/{orig}"))
        if last_rows:
            ts, orig, _ = last_rows[-1]
            f.append(self.finding("archive.latest_capture", "Latest archived capture", _ts(ts),
                                  source_url=f"https://web.archive.org/web/{ts}/{orig}"))
        for ts, orig, _status, mime in sample_rows:
            f.append(self.finding("archive.url", "Archived URL", orig, confidence=Confidence.MEDIUM,
                                  source_url=f"https://web.archive.org/web/{ts}/{orig}",
                                  attributes={"captured": _ts(ts), "mimetype": mime}))
        return Outcome(findings=f, source_urls=[x.source_url for x in f[:2] if x.source_url],
                       raw={"first": rows, "latest": last_rows[-1:] if last_rows else [], "sample": sample_rows},
                       summary=f"Archived since {_ts(rows[0][0])}; {len(sample_rows)} distinct archived URLs sampled")


# 20 ------------------------------------------------------------------------------------
class OpenCorporates(Provider):
    slug = "opencorporates"
    name = "OpenCorporates"
    category = "people"
    description = "World's largest open company database: companies and officer (director) appointments matching a name."
    query_types = (QueryType.NAME,)
    homepage = "https://opencorporates.com"
    docs_url = "https://api.opencorporates.com/documentation/API-Reference"
    free_tier = "Free for qualifying open-data projects; otherwise paid plans"
    rate_limit = "Per account plan"
    keys = (KeySpec("opencorporates_api_token", "OpenCorporates API token"),)
    options = (OptionSpec("jurisdiction", "Jurisdiction code (optional)", "", "e.g. gb, us_de"),
               OptionSpec("per_page", "Results per search", 30))
    default_confidence = Confidence.MEDIUM
    limitations = ("Officer name matches are homonym-prone: the same name can belong to many different people.",
                   "Officer addresses, dates of birth, nationality and occupation are discarded (data minimisation).")
    strip_raw_fields = ("address", "date_of_birth", "nationality", "occupation")

    async def execute(self, ctx: RunContext) -> Outcome:
        tok = self.require_key(ctx, "opencorporates_api_token")
        base = {"q": ctx.query, "api_token": tok, "per_page": int(self.opt(ctx, "per_page"))}
        if self.opt(ctx, "jurisdiction"):
            base["jurisdiction_code"] = self.opt(ctx, "jurisdiction")
        f: list[Finding] = []
        comp = await self.request(ctx, "GET", "https://api.opencorporates.com/v0.4/companies/search", params=base)
        cd = self.json_or_fail(comp) if comp else {}
        for item in (cd.get("results") or {}).get("companies", []):
            c = item.get("company", {})
            f.append(self.finding("business.company", f"Company: {c.get('name')}",
                                  f"{c.get('jurisdiction_code', '').upper()} #{c.get('company_number')} — {c.get('current_status') or 'status n/a'}",
                                  source_url=c.get("opencorporates_url"),
                                  attributes={"incorporated": c.get("incorporation_date"), "dissolved": c.get("dissolution_date"),
                                              "type": c.get("company_type")}))
        off = await self.request(ctx, "GET", "https://api.opencorporates.com/v0.4/officers/search", params=base)
        od = self.json_or_fail(off) if off else {}
        for item in (od.get("results") or {}).get("officers", []):
            o = item.get("officer", {})
            co = o.get("company") or {}
            f.append(Finding(category="business.officer", label=f"Officer record: {o.get('name')}",
                             value=f"{o.get('position') or 'officer'} at {co.get('name')} ({(co.get('jurisdiction_code') or '').upper()})",
                             provider=self.slug, source_url=o.get("opencorporates_url"),
                             provenance=Provenance.UNVERIFIED, confidence=Confidence.LOW,
                             note="Name match only — confirm identity with other evidence",
                             attributes={"start_date": o.get("start_date"), "end_date": o.get("end_date"),
                                         "company_url": co.get("opencorporates_url")}))
        n_c = len([x for x in f if x.category == "business.company"])
        return Outcome(findings=f, source_urls=[x.source_url for x in f if x.source_url],
                       raw={"companies": cd.get("results"), "officers": od.get("results")},
                       summary=f"{n_c} company and {len(f) - n_c} officer record(s) matching '{ctx.query}'")


PROVIDERS = [WaybackMachine, OpenCorporates]
