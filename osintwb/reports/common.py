"""Shared report preparation: masking, ordering and labels."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .. import analysis
from ..models import Finding, Investigation, Provenance, ProviderStatus
from ..normalize import mask_identifier
from ..providers import CATEGORY_LABELS, REGISTRY

PROVENANCE_LABEL = {
    Provenance.PROVIDER_REPORTED: "Provider-reported",
    Provenance.CORROBORATED: "Independently corroborated",
    Provenance.INVESTIGATOR: "Investigator-entered",
    Provenance.ANALYTICAL: "Analytical interpretation",
    Provenance.UNVERIFIED: "Unverified",
}
STATUS_LABEL = {
    "success": "Success", "partial": "Partial result", "no_result": "No result", "api_key_required": "API key required",
    "rate_limited": "Rate limited", "timeout": "Timeout", "unavailable": "Unavailable", "unsupported": "Unsupported",
    "error": "Error", "pending": "Pending", "running": "Running",
}
NOT_AVAILABLE = "Not available"

METHODOLOGY = (
    "The investigated identifier was validated and normalised locally, then submitted to each selected source "
    "through its documented public API or open dataset. No authentication was bypassed and no private accounts "
    "were accessed. Each source's response was normalised into findings that retain the source attribution and "
    "original URLs. Findings were cross-checked automatically: a value is marked 'independently corroborated' only "
    "when at least two sources from different upstream data families report equivalent values. Values reported by "
    "one source remain 'provider-reported'; weak signals such as username pattern matches are 'unverified'. "
    "Analyst-entered material is labelled separately."
)
DISCLAIMER = (
    "This report compiles information from third-party open sources at the time of collection. Sources can be "
    "incomplete, outdated or wrong, and their availability changes. Phone-number validation and carrier data describe "
    "numbering-plan allocation and line characteristics; they do not prove that a number is active, who holds it, or "
    "where it is used. Matching usernames, names or e-mail addresses across sites do not by themselves establish that "
    "records relate to the same individual. Every finding should be independently verified before it is relied upon, "
    "and use of this report must comply with applicable law and the investigation's authorised scope."
)


@dataclass
class ReportData:
    inv: Investigation
    masked: bool
    identifier: str
    findings: list[Finding]
    pivots_excluded: int
    summary: list[str]
    status_counts: dict[str, int]
    sources: list[dict[str, Any]] = field(default_factory=list)

    def text(self, s: Any) -> str:
        s = "" if s is None else str(s)
        if not self.masked:
            return s
        for v in sorted(self.inv.normalization.get("variants", []) + [self.inv.query, self.inv.query_input],
                        key=len, reverse=True):
            if v and len(v) >= 4:
                s = s.replace(v, mask_identifier(self.inv.query_type, v))
        return s


def prepare(inv: Investigation, masked: bool) -> ReportData:
    all_f = [f for r in inv.results.values() for f in r.findings] + inv.investigator_findings
    pivots = [f for f in all_f if f.category == "search.pivot"]
    keep = [f for f in all_f if not (masked and f.category == "search.pivot")]
    order = {Provenance.INVESTIGATOR: 0, Provenance.CORROBORATED: 1, Provenance.PROVIDER_REPORTED: 2,
             Provenance.UNVERIFIED: 3, Provenance.ANALYTICAL: 4}
    keep.sort(key=lambda f: (order.get(f.provenance, 9), f.category, f.provider))
    rd = ReportData(inv=inv, masked=masked,
                    identifier=mask_identifier(inv.query_type, inv.query) if masked else inv.query,
                    findings=keep, pivots_excluded=len(pivots) if masked else 0,
                    summary=analysis.executive_summary(inv), status_counts=analysis.status_counts(inv))
    seen: dict[str, dict[str, Any]] = {}
    for f in keep + inv.analysis:
        if f.source_url and f.category != "search.pivot":
            e = seen.setdefault(f.source_url, {"url": f.source_url, "providers": set(), "findings": 0})
            e["providers"].add(f.provider)
            e["findings"] += 1
    for r in inv.results.values():
        for u in r.source_urls:
            seen.setdefault(u, {"url": u, "providers": set(), "findings": 0})["providers"].add(r.provider)
    rd.sources = [{**v, "providers": ", ".join(sorted(v["providers"]))} for v in seen.values()]
    return rd


def provider_meta(slug: str) -> dict[str, Any]:
    p = REGISTRY.get(slug)
    if not p:
        return {"name": slug, "category": "", "homepage": ""}
    return {"name": p.name, "category": CATEGORY_LABELS.get(p.category, p.category), "homepage": p.homepage,
            "integration": p.integration, "keys": ", ".join(k.label for k in p.keys) or "None"}


def produced(status: ProviderStatus) -> bool:
    return status.produced_data


def clean(s: Any, limit: int = 3000) -> str:
    s = "" if s is None else str(s)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)[:limit]
