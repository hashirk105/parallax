"""Unified data model shared by providers, the engine, storage and reports."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


class QueryType(str, Enum):
    PHONE = "phone"
    USERNAME = "username"
    EMAIL = "email"
    NAME = "name"          # free-text person or organisation name (public web / business registers only)
    DOMAIN = "domain"      # domain or URL


class ProviderStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    NO_RESULT = "no_result"
    API_KEY_REQUIRED = "api_key_required"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    ERROR = "error"

    @property
    def produced_data(self) -> bool:
        return self in (ProviderStatus.SUCCESS, ProviderStatus.PARTIAL)


class Provenance(str, Enum):
    PROVIDER_REPORTED = "provider_reported"   # stated by one source, not cross-checked
    CORROBORATED = "corroborated"             # independently reported by >= 2 sources
    INVESTIGATOR = "investigator"             # entered manually by the analyst
    ANALYTICAL = "analytical"                 # derived by this application's analysis
    UNVERIFIED = "unverified"                 # weak signal, e.g. a username exists on a site


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    NA = "n/a"


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: new_id("f_"))
    category: str                      # e.g. phone.carrier, account.possible, web.reference
    label: str
    value: str
    provider: str
    provenance: Provenance = Provenance.PROVIDER_REPORTED
    confidence: Confidence = Confidence.MEDIUM
    source_url: str | None = None
    note: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class ProviderResult(BaseModel):
    provider: str                      # slug
    provider_name: str
    query: str
    query_type: QueryType
    status: ProviderStatus
    timestamp: str = Field(default_factory=utcnow_iso)
    duration_ms: int | None = None
    summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    source_urls: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.NA
    limitations: list[str] = Field(default_factory=list)
    error: str | None = None
    raw_data: dict[str, Any] | list[Any] | None = None


class Evidence(BaseModel):
    id: str = Field(default_factory=lambda: new_id("e_"))
    title: str
    url: str | None = None
    note: str = ""
    finding_id: str | None = None
    created_at: str = Field(default_factory=utcnow_iso)


class Investigation(BaseModel):
    id: str = Field(default_factory=lambda: "INV-" + uuid.uuid4().hex[:8].upper())
    title: str
    query_type: QueryType
    query_input: str                   # what the analyst typed
    query: str                         # normalised form used by providers
    default_region: str | None = None
    created_at: str = Field(default_factory=utcnow_iso)
    updated_at: str = Field(default_factory=utcnow_iso)
    completed_at: str | None = None
    status: str = "running"            # running | completed | cancelled
    providers_requested: list[str] = Field(default_factory=list)
    results: dict[str, ProviderResult] = Field(default_factory=dict)
    analysis: list[Finding] = Field(default_factory=list)
    investigator_findings: list[Finding] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    notes: str = ""
    conclusion: str = ""               # analyst's conclusion, printed in reports
    scope: str = ""                    # authorisation / scope statement entered by the analyst
    normalization: dict[str, Any] = Field(default_factory=dict)

    def all_findings(self) -> list[Finding]:
        out: list[Finding] = []
        for r in self.results.values():
            out.extend(r.findings)
        out.extend(self.analysis)
        out.extend(self.investigator_findings)
        return out
