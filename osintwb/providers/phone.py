"""Phone-number intelligence providers: numbering-plan metadata, validation, carrier and line type."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ..models import Confidence, Finding, Provenance, ProviderStatus, QueryType
from .base import KeySpec, OptionSpec, Outcome, Provider, ProviderFailure, RateLimited, RunContext, Unavailable

LINE_TYPE_ALIASES = {
    "mobile": "mobile", "cellphone": "mobile", "cell": "mobile", "wireless": "mobile",
    "landline": "fixed_line", "fixed_line": "fixed_line", "fixed line": "fixed_line", "fixedline": "fixed_line",
    "fixed_line_or_mobile": "fixed_line_or_mobile",
    "voip": "voip", "nonfixedvoip": "voip", "fixedvoip": "voip", "non-fixed voip": "voip", "fixed voip": "voip",
    "toll_free": "toll_free", "tollfree": "toll_free", "toll free": "toll_free",
    "premium_rate": "premium_rate", "premium": "premium_rate", "premium rate": "premium_rate",
    "shared_cost": "shared_cost", "pager": "pager", "personal": "personal_number",
    "personal_number": "personal_number", "uan": "uan", "voicemail": "voicemail",
    "satellite": "satellite", "special_services": "special_services", "unknown": "unknown",
}


def norm_line_type(v: Any) -> str | None:
    if not v:
        return None
    key = re.sub(r"[\s\-]+", " ", str(v).strip().lower())
    return LINE_TYPE_ALIASES.get(key) or LINE_TYPE_ALIASES.get(key.replace(" ", "_")) or key.replace(" ", "_")


def norm_carrier(v: Any) -> str | None:
    if not v:
        return None
    s = str(v).lower()
    s = re.sub(r"\b(inc|llc|ltd|limited|plc|corp|corporation|co|gmbh|s\.?a\.?|ag|wireless|mobility|mobile|communications|telecom)\b\.?", "", s)
    s = re.sub(r"[^a-z0-9]+", " ", s).strip()
    return s or None


def phone_findings(p: Provider, fields: dict[str, Any], source_url: str | None = None,
                   carrier_note: str | None = None) -> list[Finding]:
    """Map common phone fields to findings; attributes['norm'] carries values used for cross-checking."""
    out: list[Finding] = []
    if fields.get("valid") is not None:
        out.append(p.finding("phone.valid", "Number valid (per provider)", "yes" if fields["valid"] else "no",
                             attributes={"norm": bool(fields["valid"])}, source_url=source_url,
                             note="Format/numbering-plan validity only; not proof the number is active or assigned."))
    if fields.get("country_code"):
        cc = str(fields["country_code"]).upper()
        label = f"{fields.get('country_name') or ''} ({cc})".strip()
        out.append(p.finding("phone.country", "Country of numbering plan", label,
                             attributes={"norm": cc}, source_url=source_url))
    if fields.get("location"):
        out.append(p.finding("phone.location", "Numbering-range location", fields["location"], source_url=source_url,
                             note="Area/range the number block is allocated to, not the subscriber's location.",
                             confidence=Confidence.LOW))
    lt = norm_line_type(fields.get("line_type"))
    if lt:
        out.append(p.finding("phone.line_type", "Line type", lt, attributes={"norm": lt, "raw": fields.get("line_type")},
                             source_url=source_url))
    if fields.get("carrier"):
        out.append(p.finding("phone.carrier", "Carrier", fields["carrier"],
                             attributes={"norm": norm_carrier(fields["carrier"])}, source_url=source_url,
                             note=carrier_note))
    for k, label in (("e164", "E.164 format"), ("international", "International format"), ("local", "National format")):
        if fields.get(k):
            out.append(p.finding("phone.format", label, fields[k], confidence=Confidence.HIGH, source_url=source_url))
    return out


# 1 -------------------------------------------------------------------------------------
class LibPhoneNumber(Provider):
    slug = "libphonenumber"
    name = "libphonenumber (offline)"
    category = "phone"
    description = "Google's libphonenumber metadata via the Python 'phonenumbers' port: parsing, E.164, validity, number type, allocation-region and original carrier."
    query_types = (QueryType.PHONE,)
    homepage = "https://github.com/daviddrysdale/python-phonenumbers"
    docs_url = "https://github.com/google/libphonenumber"
    integration = "Local Python library (no network)"
    free_tier = "Free, open source (Apache-2.0)"
    rate_limit = "None (offline)"
    output_format = "Python objects"
    default_confidence = Confidence.HIGH
    limitations = (
        "Carrier is the operator the number block was originally allocated to; it does not reflect porting.",
        "Validity means the number matches the numbering plan, not that it is in service.",
    )

    async def execute(self, ctx: RunContext) -> Outcome:
        ph = ctx.phone
        fields = {
            "valid": ph.get("is_valid"), "country_code": ph.get("region"), "country_name": ph.get("country_name"),
            "location": ph.get("description"), "line_type": ph.get("number_type"),
            "carrier": ph.get("original_carrier"), "e164": ph.get("e164"),
            "international": ph.get("international"), "local": ph.get("national"),
        }
        f = phone_findings(self, fields, carrier_note="Original block allocation; porting not reflected.")
        if ph.get("timezones"):
            f.append(self.finding("phone.timezone", "Time zone(s) of numbering area", ", ".join(ph["timezones"])))
        f.append(self.finding("phone.country_calling_code", "Country calling code", f"+{ph.get('country_code')}"))
        return Outcome(findings=f, summary=f"Parsed as {ph.get('international')} ({ph.get('number_type')}, "
                                           f"{'valid' if ph.get('is_valid') else 'not valid'} for region {ph.get('region') or 'unknown'})",
                       raw=ph)


# 2 -------------------------------------------------------------------------------------
class Numverify(Provider):
    slug = "numverify"
    name = "Numverify (APILayer)"
    category = "phone"
    description = "Phone validation and lookup: validity, country, location, carrier and line type for 232 countries."
    query_types = (QueryType.PHONE,)
    homepage = "https://numverify.com"
    docs_url = "https://docs.apilayer.com/numverify/docs/api-documentation"
    free_tier = "Free plan: 100 requests / month"
    rate_limit = "Monthly quota per plan"
    keys = (KeySpec("numverify_api_key", "Numverify / APILayer key",
                    "Marketplace key (api.apilayer.com) or a legacy numverify.com access key — pick the matching endpoint option."),)
    options = (OptionSpec("endpoint", "Endpoint", "marketplace",
                          "'marketplace' = api.apilayer.com (apikey header); 'legacy' = apilayer.net (access_key param)",
                          choices=["marketplace", "legacy"]),)
    limitations = ("Carrier data may not reflect number porting.", "Validity is not proof of active service.")

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "numverify_api_key")
        number = ctx.phone["e164"].lstrip("+")
        if self.opt(ctx, "endpoint") == "legacy":
            url = "https://apilayer.net/api/validate"
            resp = await self.request(ctx, "GET", url, params={"access_key": key, "number": number})
        else:
            url = "https://api.apilayer.com/number_verification/validate"
            resp = await self.request(ctx, "GET", url, params={"number": number}, headers={"apikey": key})
        if resp is None:
            raise ProviderFailure("Endpoint not found (check endpoint option)")
        d = self.json_or_fail(resp)
        if isinstance(d, dict) and d.get("success") is False:
            err = d.get("error") or {}
            code = err.get("code")
            if code in (104, 106):
                raise RateLimited(f"Numverify quota/rate limit: {err.get('type')}")
            raise ProviderFailure(f"Numverify error {code}: {err.get('type') or err.get('info')}")
        fields = {"valid": d.get("valid"), "country_code": d.get("country_code"), "country_name": d.get("country_name"),
                  "location": d.get("location"), "line_type": d.get("line_type"), "carrier": d.get("carrier"),
                  "international": d.get("international_format"), "local": d.get("local_format")}
        return Outcome(findings=phone_findings(self, fields, "https://numverify.com"), raw=d,
                       summary=f"valid={d.get('valid')}, country={d.get('country_code')}, line_type={d.get('line_type')}, carrier={d.get('carrier') or 'n/a'}")


# 3 -------------------------------------------------------------------------------------
class Veriphone(Provider):
    slug = "veriphone"
    name = "Veriphone"
    category = "phone"
    description = "Phone validation and carrier lookup (v3 API). Optional 'current' mode adds live carrier / porting data."
    query_types = (QueryType.PHONE,)
    homepage = "https://veriphone.io"
    docs_url = "https://veriphone.io/docs/v3"
    free_tier = "Free monthly credits on signup (see pricing page)"
    rate_limit = "Credit based: static = 1 credit, current = 10 credits"
    keys = (KeySpec("veriphone_api_key", "Veriphone API key"),)
    options = (OptionSpec("mode", "Lookup mode", "static", "'current' costs 10 credits and adds porting data",
                          choices=["static", "current"]),)
    limitations = ("Static mode carrier is the original allocation.",)

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "veriphone_api_key")
        mode = self.opt(ctx, "mode")
        resp = await self.request(ctx, "GET", "https://api.veriphone.io/v3/verify",
                                  params={"phone": ctx.phone["e164"], "mode": mode},
                                  headers={"Authorization": f"Bearer {key}"})
        if resp is None:
            raise ProviderFailure("Endpoint not found")
        d = self.json_or_fail(resp)
        if d.get("status") not in (None, "success"):
            raise ProviderFailure(f"Veriphone status: {d.get('status')}")
        carrier = d.get("current_carrier") or d.get("carrier")
        line_type = d.get("current_line_type") or d.get("phone_type")
        fields = {"valid": d.get("phone_valid"), "country_code": d.get("country_code"), "country_name": d.get("country"),
                  "location": d.get("phone_region"), "line_type": line_type, "carrier": carrier,
                  "e164": d.get("e164"), "international": d.get("international_number"), "local": d.get("local_number")}
        f = phone_findings(self, fields, "https://veriphone.io",
                           carrier_note="Current carrier (live lookup)" if d.get("current_carrier") else "Static carrier data")
        if d.get("ported") is not None:
            f.append(self.finding("phone.ported", "Ported (per provider)", "yes" if d["ported"] else "no",
                                  attributes={"norm": bool(d["ported"])}))
        if d.get("original_carrier") and d.get("current_carrier"):
            f.append(self.finding("phone.original_carrier", "Original carrier", d["original_carrier"]))
        return Outcome(findings=f, raw=d,
                       summary=f"valid={d.get('phone_valid')}, type={line_type}, carrier={carrier or 'n/a'} (mode={mode})")


# 4 -------------------------------------------------------------------------------------
class AbstractPhone(Provider):
    slug = "abstract_phone"
    name = "Abstract Phone Validation"
    category = "phone"
    description = "Abstract API phone validation: validity, formats, country, location, line type and carrier."
    query_types = (QueryType.PHONE,)
    homepage = "https://www.abstractapi.com/api/phone-validation-api"
    docs_url = "https://docs.abstractapi.com/api/phone-validation"
    free_tier = "100 free requests at signup"
    rate_limit = "Per plan (requests/second and per month)"
    keys = (KeySpec("abstract_phone_api_key", "Abstract Phone Validation key", "Each Abstract API has its own key."),)
    limitations = ("Abstract is migrating customers to its Phone Intelligence API; response shape may change.",)
    strip_raw_fields = ("phone_breaches", "breached_domains")

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "abstract_phone_api_key")
        resp = await self.request(ctx, "GET", "https://phonevalidation.abstractapi.com/v1/",
                                  params={"api_key": key, "phone": ctx.phone["e164"].lstrip("+")})
        if resp is None:
            raise ProviderFailure("Endpoint not found")
        d = self.json_or_fail(resp)
        # tolerate both the classic and newer response shapes
        fmt = d.get("format") or d.get("phone_format") or {}
        country = d.get("country") or d.get("phone_location") or {}
        carrier = d.get("carrier") or (d.get("phone_carrier") or {}).get("name")
        line_type = d.get("type") or (d.get("phone_carrier") or {}).get("line_type")
        valid = d.get("valid") if "valid" in d else (d.get("phone_validation") or {}).get("is_valid")
        fields = {"valid": valid, "country_code": country.get("code") or country.get("country_code"),
                  "country_name": country.get("name") or country.get("country_name"),
                  "location": d.get("location") or country.get("region"), "line_type": line_type, "carrier": carrier,
                  "international": fmt.get("international"), "local": fmt.get("local") or fmt.get("national")}
        if valid is None and not any(fields.values()):
            raise ProviderFailure("Unrecognised response format")
        return Outcome(findings=phone_findings(self, fields, self.homepage), raw=d,
                       summary=f"valid={valid}, type={line_type}, carrier={carrier or 'n/a'}")


# 5 -------------------------------------------------------------------------------------
class TwilioLookup(Provider):
    slug = "twilio_lookup"
    name = "Twilio Lookup v2"
    category = "phone"
    description = "Twilio Lookup v2: free basic validation/formatting; paid Line Type Intelligence adds carrier and line type."
    query_types = (QueryType.PHONE,)
    homepage = "https://www.twilio.com/docs/lookup/v2-api"
    docs_url = "https://www.twilio.com/docs/lookup/v2-api/line-type-intelligence"
    free_tier = "Basic lookup free; Line Type Intelligence is billed per request"
    rate_limit = "Account concurrency limits"
    keys = (KeySpec("twilio_account_sid", "Twilio Account SID"), KeySpec("twilio_auth_token", "Twilio Auth Token"))
    options = (OptionSpec("fields", "Data packages", "line_type_intelligence",
                          "Comma-separated Lookup v2 Fields; empty = free basic lookup only"),)

    async def execute(self, ctx: RunContext) -> Outcome:
        sid = self.require_key(ctx, "twilio_account_sid")
        tok = self.require_key(ctx, "twilio_auth_token")
        params = {}
        if self.opt(ctx, "fields"):
            params["Fields"] = self.opt(ctx, "fields")
        resp = await self.request(ctx, "GET", f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(ctx.phone['e164'])}",
                                  params=params, auth=(sid, tok))
        if resp is None:
            return Outcome(summary="Twilio returned 404 for this number")
        d = self.json_or_fail(resp)
        lti = d.get("line_type_intelligence") or {}
        fields = {"valid": d.get("valid"), "country_code": d.get("country_code"),
                  "line_type": lti.get("type"), "carrier": lti.get("carrier_name"),
                  "e164": d.get("phone_number"), "local": d.get("national_format")}
        f = phone_findings(self, fields, self.homepage, carrier_note="Line Type Intelligence (reflects porting where available)")
        if d.get("validation_errors"):
            f.append(self.finding("phone.validation_errors", "Validation errors", ", ".join(d["validation_errors"])))
        lim = [] if lti else ["Line Type Intelligence not requested or not returned; carrier/line type unavailable."]
        return Outcome(findings=f, raw=d, limitations=lim,
                       summary=f"valid={d.get('valid')}, type={lti.get('type') or 'n/a'}, carrier={lti.get('carrier_name') or 'n/a'}")


# 6 -------------------------------------------------------------------------------------
class IPQualityScore(Provider):
    slug = "ipqs_phone"
    name = "IPQualityScore Phone"
    category = "phone"
    description = "Phone risk assessment: validity, line type, carrier, VoIP/prepaid flags, fraud score and abuse indicators."
    query_types = (QueryType.PHONE,)
    homepage = "https://www.ipqualityscore.com/phone-number-validation"
    docs_url = "https://www.ipqualityscore.com/documentation/phone-number-validation-api/overview"
    free_tier = "Free tier with monthly lookup allowance"
    rate_limit = "Per plan"
    keys = (KeySpec("ipqs_api_key", "IPQualityScore API key"),)
    limitations = (
        "Risk scores are proprietary heuristics; treat as indicators, not facts.",
        "Subscriber name, city, ZIP and associated e-mail fields are deliberately discarded (data minimisation).",
    )
    strip_raw_fields = ("name", "city", "zip_code", "associated_email_addresses", "user_activity", "mnc", "mcc")

    async def execute(self, ctx: RunContext) -> Outcome:
        key = self.require_key(ctx, "ipqs_api_key")
        resp = await self.request(ctx, "GET",
                                  f"https://www.ipqualityscore.com/api/json/phone/{quote(key, safe='')}/{ctx.phone['e164'].lstrip('+')}")
        if resp is None:
            raise ProviderFailure("Endpoint not found")
        d = self.json_or_fail(resp)
        if not d.get("success", False):
            msg = str(d.get("message", "unknown error"))
            if "quota" in msg.lower() or "exceeded" in msg.lower() or "credits" in msg.lower():
                raise RateLimited(msg)
            raise ProviderFailure(msg)
        fields = {"valid": d.get("valid"), "country_code": d.get("country"), "location": d.get("region"),
                  "line_type": d.get("line_type"), "carrier": d.get("carrier"), "international": d.get("formatted"),
                  "local": d.get("local_format")}
        f = phone_findings(self, fields, self.homepage)
        for k, label in (("fraud_score", "Fraud score (0-100)"), ("VOIP", "VoIP flag"), ("prepaid", "Prepaid flag"),
                         ("risky", "Risky flag"), ("recent_abuse", "Recent abuse flag"), ("spammer", "Spammer flag"),
                         ("active", "Active (provider estimate)"), ("leaked", "Appears in leaked data (provider flag)"),
                         ("do_not_call", "Do-not-call listed")):
            if d.get(k) is not None:
                f.append(self.finding("phone.risk", label, d[k], confidence=Confidence.LOW,
                                      note="Provider heuristic" if k != "do_not_call" else None))
        return Outcome(findings=f, raw=d, summary=f"valid={d.get('valid')}, fraud_score={d.get('fraud_score')}, type={d.get('line_type')}")


# 7 -------------------------------------------------------------------------------------
class PhoneInfoga(Provider):
    slug = "phoneinfoga"
    name = "PhoneInfoga (self-hosted)"
    category = "phone"
    description = "Open-source phone OSINT framework. Integrates with a local `phoneinfoga serve` REST API and runs its scanners (local, ovh, googlesearch dorks, ...)."
    query_types = (QueryType.PHONE,)
    homepage = "https://github.com/sundowndev/phoneinfoga"
    docs_url = "https://sundowndev.github.io/phoneinfoga/"
    integration = "Self-hosted REST API (v2 routes)"
    free_tier = "Free, open source (GPL-3.0)"
    rate_limit = "Depends on enabled scanners"
    default_enabled = False
    options = (
        OptionSpec("base_url", "API base URL", "http://127.0.0.1:5000/api", "Run: docker run -p 5000:5000 sundowndev/phoneinfoga serve"),
        OptionSpec("scanners", "Scanners", "local,ovh,googlesearch", "Comma-separated scanner names"),
    )
    limitations = ("Requires a running PhoneInfoga instance.", "googlesearch scanner only generates dork URLs; it does not fetch results.")

    async def execute(self, ctx: RunContext) -> Outcome:
        base = str(self.opt(ctx, "base_url")).rstrip("/")
        try:
            listing = await self.request(ctx, "GET", f"{base}/v2/scanners")
        except Unavailable as exc:
            raise Unavailable(f"PhoneInfoga not reachable at {base}") from exc
        available = {s["name"] for s in (self.json_or_fail(listing) or {}).get("scanners", [])} if listing else set()
        wanted = [s.strip() for s in str(self.opt(ctx, "scanners")).split(",") if s.strip()]
        findings: list[Finding] = []
        raw: dict[str, Any] = {}
        errors: list[str] = []
        for sc in wanted:
            if available and sc not in available:
                errors.append(f"{sc}: not available on this instance")
                continue
            resp = await self.request(ctx, "POST", f"{base}/v2/scanners/{sc}/run",
                                      json={"number": ctx.phone["e164"].lstrip("+"), "options": {}},
                                      ok_statuses=(200, 500))
            if resp is None:
                errors.append(f"{sc}: not found")
                continue
            body = self.json_or_fail(resp)
            if resp.status_code != 200 or body.get("error"):
                errors.append(f"{sc}: {body.get('error', 'error')}")
                continue
            result = body.get("result") or {}
            raw[sc] = result
            findings.extend(self._map(sc, result))
        status = None
        if errors and findings:
            status = ProviderStatus.PARTIAL
        elif errors and not findings:
            raise ProviderFailure("; ".join(errors))
        return Outcome(findings=findings, raw=raw, status=status, limitations=errors,
                       summary=f"Ran {len(raw)} scanner(s): {', '.join(raw) or 'none'}")

    def _map(self, scanner: str, r: dict[str, Any]) -> list[Finding]:
        out: list[Finding] = []
        if scanner == "local":
            out += phone_findings(self, {"valid": r.get("valid"), "country_code": r.get("country"),
                                         "carrier": r.get("carrier"), "e164": r.get("e164"),
                                         "international": r.get("international"), "local": r.get("local")},
                                  carrier_note="libphonenumber allocation data")
        elif scanner == "ovh":
            out.append(self.finding("phone.ovh", "Found in OVH number ranges", "yes" if r.get("found") else "no",
                                    note="OVH Telecom number-range check (mainly French numbers)"))
            if r.get("number_range"):
                out.append(self.finding("phone.location", "OVH number range", r["number_range"], confidence=Confidence.LOW))
        elif scanner == "googlesearch":
            for group in ("social_media", "disposable_providers", "reputation", "individuals", "general"):
                for dork in r.get(group, []) or []:
                    if dork.get("url"):
                        out.append(self.finding("search.pivot", f"Search pivot ({group})", dork.get("dork", ""),
                                                source_url=dork["url"], provenance=Provenance.ANALYTICAL,
                                                confidence=Confidence.NA, note="Manual review required"))
        else:
            out.append(self.finding(f"phoneinfoga.{scanner}", f"{scanner} result", str(r)[:500], confidence=Confidence.LOW))
        return out


PROVIDERS = [LibPhoneNumber, Numverify, Veriphone, AbstractPhone, TwilioLookup, IPQualityScore, PhoneInfoga]
