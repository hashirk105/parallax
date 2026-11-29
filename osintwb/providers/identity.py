"""Email-identifier providers: public profiles and breach-exposure checks."""
from __future__ import annotations

import hashlib
from urllib.parse import quote

from ..models import Confidence, Finding, Provenance, QueryType
from .base import KeySpec, Outcome, Provider, RunContext


# 17 ------------------------------------------------------------------------------------
class Gravatar(Provider):
    slug = "gravatar"
    name = "Gravatar Profiles API"
    category = "people"
    description = "Public Gravatar profile tied to an e-mail's SHA-256 hash: display name, avatar, self-published links and verified accounts."
    query_types = (QueryType.EMAIL,)
    homepage = "https://gravatar.com"
    docs_url = "https://docs.gravatar.com/rest/api-data-specifications/endpoints-references/"
    free_tier = "Free"
    rate_limit = "1,000 profile requests/hour with an API key; lower without"
    keys = (KeySpec("gravatar_api_key", "Gravatar API key (optional)", "Authenticated requests return the full public profile", optional=True),)
    default_confidence = Confidence.HIGH
    limitations = ("Only resolves for the primary e-mail address on a Gravatar account.",
                   "Profile content is self-published and unverified.")

    async def execute(self, ctx: RunContext) -> Outcome:
        h = hashlib.sha256(ctx.query.strip().lower().encode()).hexdigest()
        headers = {}
        key = ctx.secret("gravatar_api_key")
        if key:
            headers["Authorization"] = f"Bearer {key}"
        resp = await self.request(ctx, "GET", f"https://api.gravatar.com/v3/profiles/{h}", headers=headers)
        if resp is None:
            return Outcome(summary="No public Gravatar profile for this address")
        d = self.json_or_fail(resp)
        url = d.get("profile_url") or f"https://gravatar.com/{h}"
        f = [self.finding("account.confirmed", "Gravatar profile", url, source_url=url,
                          note="Gravatar matched the e-mail hash")]
        for k, label in (("display_name", "Display name"), ("location", "Location"), ("job_title", "Job title"),
                         ("company", "Company"), ("description", "About"), ("pronouns", "Pronouns"),
                         ("avatar_url", "Avatar URL")):
            if d.get(k):
                f.append(self.finding("profile.attribute", f"{label} (self-published)", d[k], source_url=url,
                                      confidence=Confidence.MEDIUM, note="Self-reported; unverified"))
        for acc in d.get("verified_accounts", []) or []:
            if acc.get("url") and not acc.get("is_hidden"):
                f.append(Finding(category="account.linked", label=f"Linked account: {acc.get('service_label') or acc.get('service_type')}",
                                 value=acc["url"], provider=self.slug, source_url=acc["url"],
                                 provenance=Provenance.PROVIDER_REPORTED, confidence=Confidence.MEDIUM,
                                 note="Gravatar 'verified account' link published by the profile owner"))
        return Outcome(findings=f, source_urls=[url], raw=d, summary=f"Gravatar profile found ({d.get('display_name') or 'no display name'})")


# 18 ------------------------------------------------------------------------------------
class HaveIBeenPwned(Provider):
    slug = "hibp"
    name = "Have I Been Pwned"
    category = "context"
    description = "Lists public data breaches in which an e-mail address appears (breach names, dates, exposed data classes)."
    query_types = (QueryType.EMAIL,)
    homepage = "https://haveibeenpwned.com"
    docs_url = "https://haveibeenpwned.com/API/v3"
    free_tier = "Paid subscription required for the breached-account endpoint"
    rate_limit = "Per subscription tier (requests per minute)"
    keys = (KeySpec("hibp_api_key", "HIBP API key"),)
    default_confidence = Confidence.HIGH
    limitations = ("Sensitive breaches are not returned for API-key lookups.",
                   "Presence in a breach shows the address was in a dataset, not who used it.")

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "hibp_api_key")
        resp = await self.request(ctx, "GET", f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(ctx.query)}",
                                  params={"truncateResponse": "false"},
                                  headers={"hibp-api-key": key, "user-agent": "Parallax"})
        if resp is None:
            return Outcome(summary="Address not found in any HIBP breach")
        breaches = self.json_or_fail(resp)
        f = []
        for b in breaches:
            src = f"https://haveibeenpwned.com/PwnedWebsites#{quote(b.get('Name', ''))}"
            f.append(self.finding("exposure.breach", f"Breach: {b.get('Title') or b.get('Name')}",
                                  f"{b.get('BreachDate')} — {', '.join(b.get('DataClasses', []))}", source_url=src,
                                  attributes={"domain": b.get("Domain"), "breach_date": b.get("BreachDate"),
                                              "pwn_count": b.get("PwnCount"), "verified": b.get("IsVerified"),
                                              "fabricated": b.get("IsFabricated")},
                                  note=None if b.get("IsVerified", True) else "HIBP marks this breach as unverified"))
        raw = [{k: v for k, v in b.items() if k != "Description"} for b in breaches]
        return Outcome(findings=f, source_urls=[x.source_url for x in f if x.source_url], raw=raw,
                       summary=f"Address appears in {len(breaches)} breach(es)")


PROVIDERS = [Gravatar, HaveIBeenPwned]
