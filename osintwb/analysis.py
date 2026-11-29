"""Cross-provider corroboration and summary generation. Only states what the collected data supports."""
from __future__ import annotations

from collections import Counter, defaultdict

from .models import Confidence, Finding, Investigation, Provenance, ProviderStatus, QueryType

# providers that share an upstream data source are not independent of each other
SOURCE_FAMILY = {"libphonenumber": "libphonenumber", "phoneinfoga": "libphonenumber"}
CROSS_CHECK_FIELDS = {
    "phone.country": "Country of numbering plan",
    "phone.line_type": "Line type",
    "phone.carrier": "Carrier",
    "phone.valid": "Numbering-plan validity",
}


def _family(slug: str) -> str:
    return SOURCE_FAMILY.get(slug, slug)


def _same(category: str, a, b) -> bool:
    if category == "phone.carrier" and isinstance(a, str) and isinstance(b, str):
        return a == b or (len(a) > 2 and len(b) > 2 and (a in b or b in a))
    return a == b


def corroborate(inv: Investigation) -> list[Finding]:
    out: list[Finding] = []
    if inv.query_type == QueryType.PHONE:
        by_cat: dict[str, list[Finding]] = defaultdict(list)
        for r in inv.results.values():
            for f in r.findings:
                norm = f.attributes.get("norm")
                if f.category in CROSS_CHECK_FIELDS and norm not in (None, "", "unknown", "fixed_line_or_mobile"):
                    by_cat[f.category].append(f)
        for cat, items in by_cat.items():
            label = CROSS_CHECK_FIELDS[cat]
            # cluster equivalent values
            clusters: list[list[Finding]] = []
            for f in items:
                for cl in clusters:
                    if _same(cat, cl[0].attributes["norm"], f.attributes["norm"]):
                        cl.append(f)
                        break
                else:
                    clusters.append([f])
            for cl in clusters:
                fams = {_family(f.provider) for f in cl}
                if len(fams) >= 2:
                    for f in cl:
                        f.provenance = Provenance.CORROBORATED
                        f.attributes["corroborated_by"] = sorted({x.provider for x in cl if x is not f})
            if len(clusters) == 1:
                fams = {_family(f.provider) for f in clusters[0]}
                if len(fams) >= 2:
                    out.append(Finding(category="analysis.agreement", label=f"{label}: sources agree",
                                       value=clusters[0][0].value, provider="analysis", provenance=Provenance.CORROBORATED,
                                       confidence=Confidence.HIGH if len(fams) >= 3 else Confidence.MEDIUM,
                                       note=f"Independently reported by {len(fams)} source families: "
                                            + ", ".join(sorted({f.provider for f in clusters[0]}))))
                elif len(clusters[0]) >= 1:
                    out.append(Finding(category="analysis.single_source", label=f"{label}: single source only",
                                       value=clusters[0][0].value, provider="analysis", provenance=Provenance.ANALYTICAL,
                                       confidence=Confidence.LOW,
                                       note="Not corroborated by an independent source"))
            else:
                detail = "; ".join(f"{cl[0].value} ({', '.join(sorted({f.provider for f in cl}))})" for cl in clusters)
                note = "Sources disagree."
                if cat == "phone.carrier":
                    note += " Allocation-based sources (libphonenumber) do not reflect porting; live lookups usually do."
                out.append(Finding(category="analysis.conflict", label=f"{label}: sources conflict", value=detail,
                                   provider="analysis", provenance=Provenance.ANALYTICAL, confidence=Confidence.NA,
                                   note=note))
    if inv.query_type in (QueryType.USERNAME, QueryType.EMAIL):
        confirmed = [f for f in inv.all_findings() if f.category == "account.confirmed"]
        possible = [f for f in inv.all_findings() if f.category == "account.possible"]
        if confirmed or possible:
            out.append(Finding(category="analysis.accounts", label="Account footprint",
                               value=f"{len(confirmed)} confirmed via official API, {len(possible)} possible via pattern detection",
                               provider="analysis", provenance=Provenance.ANALYTICAL, confidence=Confidence.NA,
                               note="Identical usernames across platforms are not evidence of a single owner. "
                                    "Corroborate with linked profiles, shared avatars or cross-references."))
    refs = [f for f in inv.all_findings() if f.category == "web.reference"]
    if refs:
        by_url = Counter(f.value for f in refs)
        multi = [u for u, n in by_url.items() if n >= 2]
        matched = [f for f in refs if f.attributes.get("identifier_in_snippet")]
        out.append(Finding(category="analysis.web", label="Public web references",
                           value=f"{len(by_url)} unique URLs; {len(multi)} returned by 2+ engines; "
                                 f"{len({f.value for f in matched})} show the identifier in the snippet",
                           provider="analysis", provenance=Provenance.ANALYTICAL, confidence=Confidence.NA,
                           note="Search-index presence is a lead; open and preserve the page before relying on it."))
    return out


def status_counts(inv: Investigation) -> dict[str, int]:
    return dict(Counter(r.status.value for r in inv.results.values()))


def executive_summary(inv: Investigation) -> list[str]:
    lines: list[str] = []
    res = list(inv.results.values())
    produced = [r for r in res if r.status.produced_data]
    failed = [r for r in res if r.status in (ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.UNAVAILABLE,
                                             ProviderStatus.RATE_LIMITED)]
    keyless = [r for r in res if r.status == ProviderStatus.API_KEY_REQUIRED]
    lines.append(f"{len(res)} source(s) consulted: {len(produced)} returned data, "
                 f"{len([r for r in res if r.status == ProviderStatus.NO_RESULT])} returned no result, "
                 f"{len(failed)} failed or were rate-limited, {len(keyless)} were skipped for missing API keys.")
    factual = [f for f in inv.all_findings() if f.category not in ("search.pivot",) and not f.category.startswith("analysis")]
    corr = [f for f in factual if f.provenance == Provenance.CORROBORATED]
    lines.append(f"{len(factual)} finding(s) recorded; {len(corr)} corroborated by an independent source; "
                 f"{len(inv.investigator_findings)} entered by the investigator.")
    for f in inv.analysis:
        if f.category in ("analysis.agreement", "analysis.conflict", "analysis.accounts", "analysis.web"):
            lines.append(f"{f.label}: {f.value}.")
    if inv.query_type == QueryType.PHONE:
        lines.append("Phone metadata describes the number's allocation and line characteristics; it does not identify "
                     "the subscriber or establish that the number is currently in service.")
    return lines
