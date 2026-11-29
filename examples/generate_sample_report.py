#!/usr/bin/env python3
"""Generate the sample PDF/Excel reports committed under examples/.

This builds one fully-populated investigation with representative provider
results (no network calls) so the reports demonstrate every section. The
scenario is a lawful SOC fraud-triage of a number used in a smishing campaign;
the number is from the reserved +1-XXX-555-01XX fictional range.

Run:  python examples/generate_sample_report.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from osintwb import analysis
from osintwb.models import (Confidence, Evidence, Finding, Investigation, Provenance, ProviderResult,
                            ProviderStatus, QueryType)
from osintwb.reports import build_excel, build_pdf

NUM = "+12025550171"


def f(cat, label, value, provider, *, prov=Provenance.PROVIDER_REPORTED, conf=Confidence.MEDIUM,
      url=None, note=None, **attrs) -> Finding:
    return Finding(category=cat, label=label, value=str(value), provider=provider, provenance=prov,
                   confidence=conf, source_url=url, note=note, attributes=attrs)


def result(slug, name, status, summary, findings=(), conf=Confidence.MEDIUM, duration=0, limitations=()) -> ProviderResult:
    return ProviderResult(provider=slug, provider_name=name, query=NUM, query_type=QueryType.PHONE, status=status,
                          summary=summary, findings=list(findings), confidence=conf, duration_ms=duration,
                          limitations=list(limitations))


def build() -> Investigation:
    inv = Investigation(
        title="Smishing campaign — inbound number triage",
        query_type=QueryType.PHONE, query_input="(202) 555-0171", query=NUM, default_region="US",
        scope=("SOC ticket PHISH-4471. A number is sending fake 'your bank account is locked' SMS to staff. "
               "Authorised triage under the incident-response policy; goal is to decide on blocking and reporting, "
               "not to identify an individual."),
        normalization={"phone": {"e164": NUM, "international": "+1 202-555-0171", "national": "(202) 555-0171",
                                 "country_code": 1, "region": "US", "number_type": "voip", "is_valid": True,
                                 "is_possible": True, "description": "Washington, DC"},
                       "variants": [NUM, "+1 202-555-0171", "(202) 555-0171", "2025550171"]})

    inv.results["libphonenumber"] = result(
        "libphonenumber", "libphonenumber (offline)", ProviderStatus.SUCCESS,
        "Parsed as +1 202-555-0171 (fixed_line_or_mobile, valid for region US)", conf=Confidence.HIGH, duration=3,
        findings=[
            f("phone.valid", "Number valid (per provider)", "yes", "libphonenumber", conf=Confidence.HIGH,
              note="Format/numbering-plan validity only; not proof the number is active or assigned.", norm=True),
            f("phone.country", "Country of numbering plan", "United States (US)", "libphonenumber", conf=Confidence.HIGH, norm="US"),
            f("phone.location", "Numbering-range location", "Washington, DC", "libphonenumber", conf=Confidence.LOW,
              note="Area the number block is allocated to, not the subscriber's location."),
            f("phone.format", "E.164 format", NUM, "libphonenumber", conf=Confidence.HIGH),
            f("phone.country_calling_code", "Country calling code", "+1", "libphonenumber", conf=Confidence.HIGH),
        ])

    inv.results["numverify"] = result(
        "numverify", "Numverify (APILayer)", ProviderStatus.SUCCESS,
        "valid=True, country=US, line_type=mobile, carrier=Bandwidth.com", duration=412,
        limitations=["Carrier data may not reflect number porting.", "Validity is not proof of active service."],
        findings=[
            f("phone.valid", "Number valid (per provider)", "yes", "numverify", norm=True),
            f("phone.country", "Country of numbering plan", "United States (US)", "numverify", url="https://numverify.com", norm="US"),
            f("phone.line_type", "Line type", "mobile", "numverify", url="https://numverify.com", norm="mobile"),
            f("phone.carrier", "Carrier", "Bandwidth.com", "numverify", url="https://numverify.com", norm="bandwidth"),
        ])

    inv.results["twilio_lookup"] = result(
        "twilio_lookup", "Twilio Lookup v2", ProviderStatus.SUCCESS,
        "valid=True, type=nonFixedVoip, carrier=Bandwidth.com", duration=638,
        findings=[
            f("phone.valid", "Number valid (per provider)", "yes", "twilio_lookup", norm=True),
            f("phone.line_type", "Line type", "voip", "twilio_lookup", url="https://www.twilio.com/docs/lookup/v2-api",
              note="Line Type Intelligence (reflects porting where available)", norm="voip"),
            f("phone.carrier", "Carrier", "Bandwidth.com", "twilio_lookup", norm="bandwidth"),
        ])

    inv.results["veriphone"] = result(
        "veriphone", "Veriphone", ProviderStatus.SUCCESS,
        "valid=True, type=voip, carrier=Bandwidth.com (mode=current)", duration=503,
        findings=[
            f("phone.valid", "Number valid (per provider)", "yes", "veriphone", url="https://veriphone.io", norm=True),
            f("phone.country", "Country of numbering plan", "United States (US)", "veriphone", url="https://veriphone.io", norm="US"),
            f("phone.line_type", "Line type", "voip", "veriphone", url="https://veriphone.io", norm="voip"),
            f("phone.carrier", "Carrier", "Bandwidth.com", "veriphone", url="https://veriphone.io",
              note="Current carrier (live lookup)", norm="bandwidth"),
            f("phone.ported", "Ported (per provider)", "no", "veriphone", norm=False),
        ])

    inv.results["ipqs_phone"] = result(
        "ipqs_phone", "IPQualityScore Phone", ProviderStatus.SUCCESS,
        "valid=True, fraud_score=85, type=VOIP", conf=Confidence.LOW, duration=721,
        limitations=["Risk scores are proprietary heuristics; treat as indicators, not facts.",
                     "Subscriber name, city, ZIP and associated e-mail fields are deliberately discarded (data minimisation)."],
        findings=[
            f("phone.line_type", "Line type", "voip", "ipqs_phone", url="https://www.ipqualityscore.com/phone-number-validation", norm="voip"),
            f("phone.carrier", "Carrier", "Bandwidth.com", "ipqs_phone", norm="bandwidth"),
            f("phone.risk", "Fraud score (0-100)", "85", "ipqs_phone", conf=Confidence.LOW, note="Provider heuristic"),
            f("phone.risk", "VoIP flag", "True", "ipqs_phone", conf=Confidence.LOW, note="Provider heuristic"),
            f("phone.risk", "Recent abuse flag", "True", "ipqs_phone", conf=Confidence.LOW, note="Provider heuristic"),
            f("phone.risk", "Risky flag", "True", "ipqs_phone", conf=Confidence.LOW, note="Provider heuristic"),
            f("phone.risk", "Active (provider estimate)", "True", "ipqs_phone", conf=Confidence.LOW, note="Provider heuristic"),
        ])

    inv.results["brave_search"] = result(
        "brave_search", "Brave Search API", ProviderStatus.SUCCESS,
        "2 indexed reference(s)", conf=Confidence.LOW, duration=489,
        findings=[
            f("web.reference", "202-555-0171 - Who Called Me? Reports", "https://whocalledme.example/202-555-0171",
              "brave_search", prov=Provenance.PROVIDER_REPORTED, conf=Confidence.MEDIUM,
              url="https://whocalledme.example/202-555-0171", note="Identifier appears in title/snippet",
              snippet="14 reports in the last week. Callers describe a text saying the bank account is locked, with a link.",
              identifier_in_snippet=True, engine="Brave Search API"),
            f("web.reference", "Scam SMS thread — bank 'account locked' link", "https://scamforum.example/t/9921",
              "brave_search", prov=Provenance.PROVIDER_REPORTED, conf=Confidence.MEDIUM,
              url="https://scamforum.example/t/9921", note="Identifier appears in title/snippet",
              snippet="Got this from 202-555-0171, same wording as the HBL phishing wave. Do not click.",
              identifier_in_snippet=True, engine="Brave Search API"),
        ])

    inv.results["dork_builder"] = result(
        "dork_builder", "Search pivot builder (offline)", ProviderStatus.SUCCESS,
        "Generated 20 pivot links", conf=Confidence.NA, duration=1,
        findings=[
            f("search.pivot", "Spam / reputation reports — Google", '("+12025550171") (spam OR scam OR complaint)',
              "dork_builder", prov=Provenance.ANALYTICAL, conf=Confidence.NA,
              url="https://www.google.com/search?q=%28%22%2B12025550171%22%29+%28spam+OR+scam%29", note="Manual review pivot", engine="Google"),
            f("search.pivot", "Documents — Google", '("+12025550171") (filetype:pdf OR filetype:xls)', "dork_builder",
              prov=Provenance.ANALYTICAL, conf=Confidence.NA,
              url="https://www.google.com/search?q=docs", note="Manual review pivot", engine="Google"),
        ])

    inv.results["abstract_phone"] = result(
        "abstract_phone", "Abstract Phone Validation", ProviderStatus.API_KEY_REQUIRED,
        "Abstract Phone Validation key is not configured")
    inv.results["hibp"] = ProviderResult(provider="hibp", provider_name="Have I Been Pwned", query=NUM,
                                         query_type=QueryType.PHONE, status=ProviderStatus.UNSUPPORTED,
                                         summary="Have I Been Pwned does not support phone queries")
    inv.results["phoneinfoga"] = result("phoneinfoga", "PhoneInfoga (self-hosted)", ProviderStatus.UNAVAILABLE,
                                        "PhoneInfoga not reachable at http://127.0.0.1:5000/api", duration=204)

    # Investigator-entered facts
    inv.investigator_findings = [
        Finding(category="investigator.note", label="Internal reports", value="Three staff received an identical "
                "'HBL: your account is locked, verify now' SMS from this number on 28-29 Nov 2026.",
                provider="investigator", provenance=Provenance.INVESTIGATOR, confidence=Confidence.HIGH,
                note="Source: helpdesk tickets HD-8841, HD-8847, HD-8850"),
        Finding(category="investigator.note", label="Link in message", value="hxxps://hbl-verify[.]example/secure — "
                "credential-harvesting page imitating the bank's login.",
                provider="investigator", provenance=Provenance.INVESTIGATOR, confidence=Confidence.HIGH,
                note="Defanged; submitted to the takedown queue."),
    ]

    inv.evidence = [
        Evidence(title="Screenshot of phishing SMS (ticket HD-8841)", url=None,
                 note="Stored in case folder \\\\soc\\cases\\PHISH-4471\\sms-01.png; SHA-256 recorded in the ticket."),
        Evidence(title="Who Called Me reports page", url="https://whocalledme.example/202-555-0171",
                 note="14 reports describing the same lure; captured to PDF for the record."),
    ]

    inv.notes = ("Triage of a number used in an active smishing wave targeting staff with a fake bank-lockout lure.\n"
                 "All five phone sources agree the number is a live US VoIP line on Bandwidth.com. IPQualityScore "
                 "returns a fraud score of 85 with recent-abuse and risky flags, consistent with disposable VoIP "
                 "used for bulk SMS. Two independent public references and internal helpdesk tickets corroborate the "
                 "lure wording.\n"
                 "Subscriber identity is not determinable from open sources and is not required to mitigate. "
                 "Attribution, if needed, must go through the carrier and law enforcement under legal process.")

    inv.conclusion = ("The number is a live VoIP line (Bandwidth.com, US) with strong abuse signals and public "
                      "reports matching the internal lure. Assessment: part of an ongoing smishing campaign. "
                      "Recommended actions: (1) block the number and the harvesting domain at the SMS gateway and "
                      "web proxy; (2) send an awareness note to staff; (3) report the number to the carrier's abuse "
                      "desk and to the national CERT/FIA cybercrime unit with this report attached. Subscriber "
                      "identity was not pursued, as it is outside lawful OSINT and unnecessary for containment.")

    inv.status = "completed"
    inv.completed_at = inv.created_at
    inv.providers_requested = list(inv.results)
    inv.analysis = analysis.corroborate(inv)
    return inv


def main() -> None:
    out = Path(__file__).resolve().parent
    inv = build()
    (out / "sample-report.pdf").write_bytes(
        build_pdf(inv, masked=False, analyst="J. Rao (SOC Analyst)", organization="Example Corp CSIRT",
                  classification="UNVERIFIED OSINT — INTERNAL USE"))
    (out / "sample-report.xlsx").write_bytes(build_excel(inv, masked=False))
    print("Wrote", out / "sample-report.pdf", "and", out / "sample-report.xlsx")


if __name__ == "__main__":
    main()
