"""Unit tests: normalisation, masking, provider status mapping and every provider's response parsing (HTTP mocked)."""
import asyncio
import hashlib
import json

import httpx
import pytest
import respx

from osintwb.models import Provenance, ProviderStatus, QueryType
from osintwb.normalize import QueryValidationError, mask_identifier, normalize_query
from osintwb.providers import REGISTRY
from osintwb.providers.base import RunContext

PHONE = "+1 650-253-0000"   # Google HQ switchboard, a published business number


def ctx_for(qt, raw, secrets=None, options=None, client=None):
    q, meta = normalize_query(qt, raw, "US")
    return RunContext(query=q, query_type=qt, meta=meta, client=client or httpx.AsyncClient(),
                      secret=lambda n: (secrets or {}).get(n), options=options or {}, user_agent="test", timeout=5)


def run(slug, ctx):
    return asyncio.run(REGISTRY[slug].run(ctx))


# ---------------------------------------------------------------- normalisation
def test_phone_normalisation():
    q, meta = normalize_query(QueryType.PHONE, PHONE, "US")
    assert q == "+16502530000"
    assert meta["phone"]["region"] == "US"
    assert meta["phone"]["is_valid"] is True
    assert "(650) 253-0000" in meta["variants"]


def test_phone_national_needs_region_and_00_prefix():
    q, _ = normalize_query(QueryType.PHONE, "020 7946 0958", "GB")
    assert q == "+442079460958"
    q2, _ = normalize_query(QueryType.PHONE, "0044 20 7946 0958", None)
    assert q2 == q


@pytest.mark.parametrize("qt,raw", [(QueryType.PHONE, "abc"), (QueryType.PHONE, "+1 2"), (QueryType.EMAIL, "nope@"),
                                    (QueryType.USERNAME, "has space"), (QueryType.DOMAIN, "not a domain"),
                                    (QueryType.NAME, "ab"), (QueryType.USERNAME, "x" * 300)])
def test_invalid_inputs(qt, raw):
    with pytest.raises(QueryValidationError):
        normalize_query(qt, raw, "US")


def test_domain_from_url():
    assert normalize_query(QueryType.DOMAIN, "https://Sub.Example.org/path?x=1")[0] == "sub.example.org"


def test_masking():
    assert mask_identifier("phone", "+16502530000") == "+16•••••••00"
    assert mask_identifier("email", "jane.doe@example.com") == "j•••@e•••.com"
    assert mask_identifier("username", "octocat") == "oc•••••"


# ---------------------------------------------------------------- base behaviour
def test_unsupported_and_missing_key():
    r = run("numverify", ctx_for(QueryType.USERNAME, "octocat"))
    assert r.status == ProviderStatus.UNSUPPORTED
    r = run("numverify", ctx_for(QueryType.PHONE, PHONE))
    assert r.status == ProviderStatus.API_KEY_REQUIRED and not r.findings


@respx.mock
def test_rate_limit_and_server_error_mapping():
    respx.get("https://api.veriphone.io/v3/verify").mock(return_value=httpx.Response(429, headers={"retry-after": "30"}))
    r = run("veriphone", ctx_for(QueryType.PHONE, PHONE, {"veriphone_api_key": "k" * 10}))
    assert r.status == ProviderStatus.RATE_LIMITED and "30" in r.summary
    respx.get("https://api.veriphone.io/v3/verify").mock(return_value=httpx.Response(503))
    assert run("veriphone", ctx_for(QueryType.PHONE, PHONE, {"veriphone_api_key": "k" * 10})).status == ProviderStatus.UNAVAILABLE
    respx.get("https://api.veriphone.io/v3/verify").mock(return_value=httpx.Response(401))
    assert run("veriphone", ctx_for(QueryType.PHONE, PHONE, {"veriphone_api_key": "k" * 10})).status == ProviderStatus.ERROR


@respx.mock
def test_timeout_mapping():
    respx.get("https://api.github.com/users/octocat").mock(side_effect=httpx.ReadTimeout("slow"))
    assert run("github", ctx_for(QueryType.USERNAME, "octocat")).status == ProviderStatus.TIMEOUT


@respx.mock
def test_network_failure_is_unavailable():
    respx.get("https://gitlab.com/api/v4/users").mock(side_effect=httpx.ConnectError("down"))
    assert run("gitlab", ctx_for(QueryType.USERNAME, "octocat")).status == ProviderStatus.UNAVAILABLE


# ---------------------------------------------------------------- phone providers
def test_libphonenumber():
    r = run("libphonenumber", ctx_for(QueryType.PHONE, PHONE))
    assert r.status == ProviderStatus.SUCCESS
    cats = {f.category for f in r.findings}
    assert {"phone.valid", "phone.country", "phone.line_type", "phone.format"} <= cats


@respx.mock
def test_numverify_both_endpoints():
    body = {"valid": True, "number": "16502530000", "local_format": "6502530000", "international_format": "+16502530000",
            "country_prefix": "+1", "country_code": "US", "country_name": "United States of America",
            "location": "Mountain View", "carrier": "", "line_type": "landline"}
    m = respx.get("https://api.apilayer.com/number_verification/validate").mock(return_value=httpx.Response(200, json=body))
    r = run("numverify", ctx_for(QueryType.PHONE, PHONE, {"numverify_api_key": "secretkey1"}))
    assert r.status == ProviderStatus.SUCCESS and m.calls[0].request.headers["apikey"] == "secretkey1"
    lt = next(f for f in r.findings if f.category == "phone.line_type")
    assert lt.value == "fixed_line"
    respx.get("https://apilayer.net/api/validate").mock(
        return_value=httpx.Response(200, json={"success": False, "error": {"code": 104, "type": "usage_limit_reached"}}))
    r = run("numverify", ctx_for(QueryType.PHONE, PHONE, {"numverify_api_key": "secretkey1"}, {"endpoint": "legacy"}))
    assert r.status == ProviderStatus.RATE_LIMITED


@respx.mock
def test_veriphone_current_mode():
    respx.get("https://api.veriphone.io/v3/verify").mock(return_value=httpx.Response(200, json={
        "status": "success", "phone": "+16502530000", "phone_valid": True, "phone_type": "fixed_line", "phone_region": "California",
        "country": "United States", "country_code": "US", "country_prefix": "1", "international_number": "+1 650-253-0000",
        "local_number": "(650) 253-0000", "e164": "+16502530000", "carrier": "", "mode": "current",
        "current_carrier": "Example Telecom", "original_carrier": "Pacific Bell", "ported": True}))
    r = run("veriphone", ctx_for(QueryType.PHONE, PHONE, {"veriphone_api_key": "k" * 10}, {"mode": "current"}))
    assert any(f.category == "phone.ported" and f.value == "yes" for f in r.findings)
    assert next(f for f in r.findings if f.category == "phone.carrier").value == "Example Telecom"


@respx.mock
def test_abstract_classic_shape():
    respx.get("https://phonevalidation.abstractapi.com/v1/").mock(return_value=httpx.Response(200, json={
        "phone": "16502530000", "valid": True, "format": {"international": "+16502530000", "local": "(650) 253-0000"},
        "country": {"code": "US", "name": "United States", "prefix": "+1"}, "location": "California", "type": "Landline",
        "carrier": "Pacific Bell"}))
    r = run("abstract_phone", ctx_for(QueryType.PHONE, PHONE, {"abstract_phone_api_key": "k" * 10}))
    assert r.status == ProviderStatus.SUCCESS
    assert next(f for f in r.findings if f.category == "phone.line_type").value == "fixed_line"


@respx.mock
def test_twilio_basic_auth_and_lti():
    m = respx.get("https://lookups.twilio.com/v2/PhoneNumbers/%2B16502530000").mock(return_value=httpx.Response(200, json={
        "calling_country_code": "1", "country_code": "US", "phone_number": "+16502530000", "national_format": "(650) 253-0000",
        "valid": True, "validation_errors": [], "line_type_intelligence": {"carrier_name": "Pacific Bell", "type": "landline"}}))
    r = run("twilio_lookup", ctx_for(QueryType.PHONE, PHONE, {"twilio_account_sid": "AC123", "twilio_auth_token": "tok12345"}))
    assert r.status == ProviderStatus.SUCCESS
    assert m.calls[0].request.headers["authorization"].startswith("Basic ")
    assert m.calls[0].request.url.params["Fields"] == "line_type_intelligence"


@respx.mock
def test_ipqs_strips_personal_fields():
    respx.get(url__regex=r"https://www\.ipqualityscore\.com/api/json/phone/.+").mock(return_value=httpx.Response(200, json={
        "success": True, "valid": True, "formatted": "+16502530000", "local_format": "(650) 253-0000", "fraud_score": 0,
        "VOIP": False, "prepaid": None, "carrier": "Pacific Bell", "line_type": "Landline", "country": "US", "region": "CA",
        "name": "SOME PERSON", "city": "Mountain View", "zip_code": "94043", "active": True}))
    r = run("ipqs_phone", ctx_for(QueryType.PHONE, PHONE, {"ipqs_api_key": "k" * 10}))
    assert r.status == ProviderStatus.SUCCESS
    raw = json.dumps(r.raw_data)
    assert "SOME PERSON" not in raw and "94043" not in raw
    assert not any("SOME PERSON" in f.value for f in r.findings)


@respx.mock
def test_phoneinfoga_partial():
    base = "http://127.0.0.1:5000/api"
    respx.get(f"{base}/v2/scanners").mock(return_value=httpx.Response(200, json={"scanners": [{"name": "local"}, {"name": "ovh"}]}))
    respx.post(f"{base}/v2/scanners/local/run").mock(return_value=httpx.Response(200, json={"result": {
        "valid": True, "e164": "+16502530000", "international": "16502530000", "country": "US", "carrier": ""}}))
    respx.post(f"{base}/v2/scanners/ovh/run").mock(return_value=httpx.Response(500, json={"error": "not a French number"}))
    r = run("phoneinfoga", ctx_for(QueryType.PHONE, PHONE))
    assert r.status == ProviderStatus.PARTIAL
    assert any("googlesearch" in l for l in r.limitations)


# ---------------------------------------------------------------- search providers
@respx.mock
def test_brave_and_match_detection():
    m = respx.get("https://api.search.brave.com/res/v1/web/search").mock(return_value=httpx.Response(200, json={"web": {"results": [
        {"url": "https://example.com/contact", "title": "Contact", "description": "Call us on (650) 253-0000"},
        {"url": "https://example.com/other", "title": "Other", "description": "nothing here"}]}}))
    r = run("brave_search", ctx_for(QueryType.PHONE, PHONE, {"brave_api_key": "k" * 10}))
    assert '"+16502530000" OR' in m.calls[0].request.url.params["q"]
    a, b = r.findings
    assert a.attributes["identifier_in_snippet"] and a.provenance == Provenance.PROVIDER_REPORTED
    assert not b.attributes["identifier_in_snippet"] and b.provenance == Provenance.UNVERIFIED


@respx.mock
def test_tavily_serpapi_searxng():
    respx.post("https://api.tavily.com/search").mock(return_value=httpx.Response(200, json={"results": [
        {"url": "https://a.example/1", "title": "octocat profile", "content": "octocat"}]}))
    assert run("tavily", ctx_for(QueryType.USERNAME, "octocat", {"tavily_api_key": "tvly-1234"})).status == ProviderStatus.SUCCESS
    respx.get("https://serpapi.com/search.json").mock(return_value=httpx.Response(200, json={"organic_results": [
        {"link": "https://b.example/2", "title": "B", "snippet": "octocat"}]}))
    assert len(run("serpapi", ctx_for(QueryType.USERNAME, "octocat", {"serpapi_api_key": "k" * 10})).findings) == 1
    respx.get("http://127.0.0.1:8888/search").mock(return_value=httpx.Response(200, json={"results": [
        {"url": "https://c.example/3", "title": "C", "content": "x"}], "unresponsive_engines": [["google", "timeout"]]}))
    r = run("searxng", ctx_for(QueryType.USERNAME, "octocat"))
    assert r.status == ProviderStatus.SUCCESS and any("google" in l for l in r.limitations)


def test_dork_builder_all_types():
    for qt, raw in [(QueryType.PHONE, PHONE), (QueryType.USERNAME, "octocat"), (QueryType.EMAIL, "a@example.com"),
                    (QueryType.NAME, "Ada Lovelace"), (QueryType.DOMAIN, "example.org")]:
        r = run("dork_builder", ctx_for(qt, raw))
        assert r.status == ProviderStatus.SUCCESS and all(f.category == "search.pivot" for f in r.findings)


# ---------------------------------------------------------------- username providers
@respx.mock
def test_whatsmyname(monkeypatch, tmp_path):
    from osintwb.providers import username as um
    monkeypatch.setattr(um, "CACHE_DIR", tmp_path)
    ds = {"license": ["CC BY-SA"], "sites": [
        {"name": "SiteA", "uri_check": "https://a.test/u/{account}", "e_code": 200, "e_string": "profile-card",
         "m_code": 404, "m_string": "not found", "cat": "social"},
        {"name": "SiteB", "uri_check": "https://b.test/{account}", "e_code": 200, "e_string": "user", "m_code": 404,
         "m_string": "missing", "cat": "coding"},
        {"name": "SiteC", "uri_check": "https://c.test/api", "uri_pretty": "https://c.test/{account}",
         "post_body": '{"u":"{account}"}', "e_code": 200, "e_string": '"id":', "m_code": 200, "m_string": "null", "cat": "gaming"},
        {"name": "Protected", "uri_check": "https://d.test/{account}", "e_code": 200, "e_string": "x", "m_code": 404,
         "m_string": "y", "cat": "social", "protection": ["cloudflare"]}]}
    respx.get(um.WMN_URL).mock(return_value=httpx.Response(200, json=ds))
    respx.get("https://a.test/u/octocat").mock(return_value=httpx.Response(200, text="<div class=profile-card>"))
    respx.get("https://b.test/octocat").mock(return_value=httpx.Response(404, text="missing"))
    c = respx.post("https://c.test/api").mock(return_value=httpx.Response(200, text='{"id": 5}'))
    r = run("whatsmyname", ctx_for(QueryType.USERNAME, "octocat"))
    assert {f.attributes["site"] for f in r.findings} == {"SiteA", "SiteC"}
    assert all(f.provenance == Provenance.UNVERIFIED for f in r.findings)
    assert json.loads(c.calls[0].request.content) == {"u": "octocat"}
    assert r.raw_data["checked"] == 3   # protected site skipped
    assert (tmp_path / "wmn-data.json").exists()


@respx.mock
def test_github_gitlab_hn():
    respx.get("https://api.github.com/users/octocat").mock(return_value=httpx.Response(200, json={
        "login": "octocat", "html_url": "https://github.com/octocat", "name": "The Octocat", "company": "@github",
        "public_repos": 8, "created_at": "2011-01-25T18:44:36Z"}))
    r = run("github", ctx_for(QueryType.USERNAME, "octocat"))
    assert r.status == ProviderStatus.SUCCESS and r.findings[0].category == "account.confirmed"
    respx.get("https://api.github.com/users/nobody").mock(return_value=httpx.Response(404))
    assert run("github", ctx_for(QueryType.USERNAME, "nobody")).status == ProviderStatus.NO_RESULT
    respx.get("https://api.github.com/users/limited").mock(return_value=httpx.Response(403))
    assert run("github", ctx_for(QueryType.USERNAME, "limited")).status == ProviderStatus.RATE_LIMITED
    respx.get("https://gitlab.com/api/v4/users").mock(return_value=httpx.Response(200, json=[]))
    assert run("gitlab", ctx_for(QueryType.USERNAME, "octocat")).status == ProviderStatus.NO_RESULT
    respx.get("https://hacker-news.firebaseio.com/v0/user/pg.json").mock(return_value=httpx.Response(200, json={
        "id": "pg", "created": 1160418092, "karma": 155111, "submitted": [1, 2, 3]}))
    r = run("hackernews", ctx_for(QueryType.USERNAME, "pg"))
    assert r.status == ProviderStatus.SUCCESS and "submitted" not in r.raw_data
    respx.get("https://hacker-news.firebaseio.com/v0/user/zzz.json").mock(return_value=httpx.Response(200, text="null"))
    assert run("hackernews", ctx_for(QueryType.USERNAME, "zzz")).status == ProviderStatus.NO_RESULT


# ---------------------------------------------------------------- email / context providers
@respx.mock
def test_gravatar_hash_and_hibp():
    email = "MyEmailAddress@example.com "
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    assert h == "84059b07d4be67b806386c0aad8070a23f18836bbaae342275dc0a83414c32ee"   # value from Gravatar docs
    respx.get(f"https://api.gravatar.com/v3/profiles/{h}").mock(return_value=httpx.Response(200, json={
        "hash": h, "display_name": "Jane", "profile_url": "https://gravatar.com/jane",
        "verified_accounts": [{"service_label": "GitHub", "url": "https://github.com/jane", "is_hidden": False}]}))
    r = run("gravatar", ctx_for(QueryType.EMAIL, email.strip()))
    assert any(f.category == "account.linked" for f in r.findings)
    m = respx.get("https://haveibeenpwned.com/api/v3/breachedaccount/myemailaddress%40example.com").mock(
        return_value=httpx.Response(200, json=[{"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
                                                "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Passwords"],
                                                "IsVerified": True, "Description": "long html"}]))
    r = run("hibp", ctx_for(QueryType.EMAIL, email.strip(), {"hibp_api_key": "k" * 10}))
    assert r.status == ProviderStatus.SUCCESS and m.calls[0].request.headers["hibp-api-key"] == "k" * 10
    assert "Description" not in r.raw_data[0]


@respx.mock
def test_wayback_and_opencorporates():
    def cdx(request):
        p = request.url.params
        if p.get("collapse"):
            return httpx.Response(200, json=[["timestamp", "original", "statuscode", "mimetype"],
                                             ["20100101000000", "http://example.org/a", "200", "text/html"]])
        if p.get("limit") == "-1":
            return httpx.Response(200, json=[["timestamp", "original", "statuscode"], ["20240101000000", "http://example.org/", "200"]])
        return httpx.Response(200, json=[["timestamp", "original", "statuscode"], ["19980101000000", "http://example.org/", "200"]])
    respx.get("https://web.archive.org/cdx/search/cdx").mock(side_effect=cdx)
    r = run("wayback", ctx_for(QueryType.DOMAIN, "example.org"))
    assert r.findings[0].value.startswith("1998-01-01") and r.findings[1].value.startswith("2024-01-01")
    respx.get("https://api.opencorporates.com/v0.4/companies/search").mock(return_value=httpx.Response(200, json={
        "results": {"companies": [{"company": {"name": "ADA LTD", "company_number": "1", "jurisdiction_code": "gb",
                                               "current_status": "Active", "opencorporates_url": "https://opencorporates.com/companies/gb/1"}}]}}))
    respx.get("https://api.opencorporates.com/v0.4/officers/search").mock(return_value=httpx.Response(200, json={
        "results": {"officers": [{"officer": {"name": "ADA LOVELACE", "position": "director", "address": "1 Secret St",
                                              "date_of_birth": "1815-12-10", "company": {"name": "ADA LTD", "jurisdiction_code": "gb"},
                                              "opencorporates_url": "https://opencorporates.com/officers/9"}}]}}))
    r = run("opencorporates", ctx_for(QueryType.NAME, "Ada Lovelace", {"opencorporates_api_token": "k" * 10}))
    assert len(r.findings) == 2
    raw = json.dumps(r.raw_data)
    assert "Secret St" not in raw and "1815" not in raw
    officer = next(f for f in r.findings if f.category == "business.officer")
    assert officer.provenance == Provenance.UNVERIFIED
