"""Common provider interface.

Every provider subclasses :class:`Provider` and implements :meth:`execute`. The base class
handles key checks, timeouts, HTTP error mapping, status reporting and result envelopes so
that a failing provider can never be presented as a successful one.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar

import httpx

from ..models import Confidence, Finding, ProviderResult, ProviderStatus, QueryType

log = logging.getLogger("osintwb.providers")


@dataclass
class KeySpec:
    name: str                 # secret name, e.g. "numverify_api_key"
    label: str
    help: str = ""
    optional: bool = False    # provider works without it (e.g. higher rate limits with it)


@dataclass
class OptionSpec:
    name: str
    label: str
    default: Any
    help: str = ""
    choices: list[str] | None = None


@dataclass
class RunContext:
    query: str
    query_type: QueryType
    meta: dict[str, Any]
    client: httpx.AsyncClient
    secret: Callable[[str], str | None]
    options: dict[str, Any]
    user_agent: str
    timeout: float

    @property
    def phone(self) -> dict[str, Any]:
        return self.meta.get("phone", {})

    @property
    def variants(self) -> list[str]:
        return self.meta.get("variants", [self.query])


# --- control-flow exceptions mapped to statuses ------------------------------------------
class ProviderSignal(Exception):
    status: ProviderStatus = ProviderStatus.ERROR

    def __init__(self, message: str = "", raw: Any = None):
        super().__init__(message)
        self.raw = raw


class RateLimited(ProviderSignal):
    status = ProviderStatus.RATE_LIMITED


class Unavailable(ProviderSignal):
    status = ProviderStatus.UNAVAILABLE


class MissingKey(ProviderSignal):
    status = ProviderStatus.API_KEY_REQUIRED


class ProviderFailure(ProviderSignal):
    status = ProviderStatus.ERROR


@dataclass
class Outcome:
    """What :meth:`Provider.execute` returns. Status is inferred if not given."""

    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    source_urls: list[str] = field(default_factory=list)
    raw: Any = None
    status: ProviderStatus | None = None
    confidence: Confidence | None = None
    limitations: list[str] = field(default_factory=list)


class Provider:
    slug: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[str]           # phone | people | username | search | context
    description: ClassVar[str]
    query_types: ClassVar[tuple[QueryType, ...]]
    homepage: ClassVar[str]
    docs_url: ClassVar[str] = ""
    integration: ClassVar[str] = "REST API"
    free_tier: ClassVar[str] = ""
    rate_limit: ClassVar[str] = ""
    output_format: ClassVar[str] = "JSON"
    keys: ClassVar[tuple[KeySpec, ...]] = ()
    options: ClassVar[tuple[OptionSpec, ...]] = ()
    limitations: ClassVar[tuple[str, ...]] = ()
    default_confidence: ClassVar[Confidence] = Confidence.MEDIUM
    default_enabled: ClassVar[bool] = True
    timeout: ClassVar[float | None] = None
    # fields stripped from raw payloads before storage (data minimisation)
    strip_raw_fields: ClassVar[tuple[str, ...]] = ()

    # ------------------------------------------------------------------ metadata
    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "slug": cls.slug, "name": cls.name, "category": cls.category, "description": cls.description,
            "query_types": [q.value for q in cls.query_types], "homepage": cls.homepage,
            "docs_url": cls.docs_url, "integration": cls.integration, "free_tier": cls.free_tier,
            "rate_limit": cls.rate_limit, "output_format": cls.output_format,
            "keys": [k.__dict__ for k in cls.keys],
            "options": [o.__dict__ for o in cls.options],
            "limitations": list(cls.limitations), "default_enabled": cls.default_enabled,
        }

    def supports(self, qt: QueryType) -> bool:
        return qt in self.query_types

    # ------------------------------------------------------------------ helpers
    def require_key(self, ctx: RunContext, name: str) -> str:
        val = ctx.secret(name)
        if not val:
            spec = next((k for k in self.keys if k.name == name), None)
            raise MissingKey(f"{spec.label if spec else name} is not configured")
        return val

    def opt(self, ctx: RunContext, name: str) -> Any:
        if name in ctx.options and ctx.options[name] not in (None, ""):
            return ctx.options[name]
        spec = next((o for o in self.options if o.name == name), None)
        return spec.default if spec else None

    async def request(
        self,
        ctx: RunContext,
        method: str,
        url: str,
        *,
        ok_statuses: tuple[int, ...] = (200,),
        not_found_statuses: tuple[int, ...] = (404,),
        **kwargs: Any,
    ) -> httpx.Response | None:
        """HTTP call with uniform error mapping. Returns None for a 'not found' status."""
        headers = {"User-Agent": "Parallax/1.0", "Accept": "application/json"}
        headers.update(kwargs.pop("headers", {}) or {})
        try:
            resp = await ctx.client.request(method, url, headers=headers, timeout=ctx.timeout, **kwargs)
        except httpx.TimeoutException:
            raise
        except httpx.HTTPError as exc:
            raise Unavailable(f"Network error: {type(exc).__name__}") from exc
        if resp.status_code in ok_statuses:
            return resp
        if resp.status_code in not_found_statuses:
            return None
        if resp.status_code == 429:
            retry = resp.headers.get("retry-after")
            raise RateLimited("Rate limited by provider" + (f"; retry after {retry}s" if retry else ""))
        if resp.status_code in (401, 403):
            raise ProviderFailure(f"Credentials rejected or access denied (HTTP {resp.status_code})")
        if resp.status_code == 402:
            raise RateLimited("Provider reports insufficient credits / quota (HTTP 402)")
        if resp.status_code >= 500:
            raise Unavailable(f"Provider server error (HTTP {resp.status_code})")
        raise ProviderFailure(f"Unexpected HTTP {resp.status_code}: {resp.text[:200]}")

    @staticmethod
    def json_or_fail(resp: httpx.Response) -> Any:
        try:
            return resp.json()
        except ValueError as exc:
            raise ProviderFailure("Provider returned non-JSON response") from exc

    def finding(self, category: str, label: str, value: Any, **kw: Any) -> Finding:
        kw.setdefault("confidence", self.default_confidence)
        return Finding(category=category, label=label, value=str(value), provider=self.slug, **kw)

    def minimise(self, raw: Any) -> Any:
        if not self.strip_raw_fields:
            return raw

        def walk(o: Any) -> Any:
            if isinstance(o, dict):
                return {k: walk(v) for k, v in o.items() if k not in self.strip_raw_fields}
            if isinstance(o, list):
                return [walk(v) for v in o]
            return o

        return walk(raw)

    # ------------------------------------------------------------------ execution
    async def execute(self, ctx: RunContext) -> Outcome:  # pragma: no cover - abstract
        raise NotImplementedError

    async def run(self, ctx: RunContext) -> ProviderResult:
        start = time.monotonic()
        base = dict(provider=self.slug, provider_name=self.name, query=ctx.query, query_type=ctx.query_type,
                    limitations=list(self.limitations))
        if not self.supports(ctx.query_type):
            return ProviderResult(**base, status=ProviderStatus.UNSUPPORTED,
                                  summary=f"{self.name} does not support {ctx.query_type.value} queries")
        for k in self.keys:
            if not k.optional and not ctx.secret(k.name):
                return ProviderResult(**base, status=ProviderStatus.API_KEY_REQUIRED,
                                      summary=f"{k.label} is not configured", error="API key required")
        timeout = self.timeout or ctx.timeout
        try:
            out = await asyncio.wait_for(self.execute(ctx), timeout=timeout + 5)
            status = out.status or (ProviderStatus.SUCCESS if out.findings else ProviderStatus.NO_RESULT)
            res = ProviderResult(
                **{**base, "limitations": list(self.limitations) + out.limitations},
                status=status, summary=out.summary,
                findings=out.findings, source_urls=list(dict.fromkeys(out.source_urls)),
                confidence=out.confidence or (self.default_confidence if out.findings else Confidence.NA),
                raw_data=self.minimise(out.raw),
            )
        except (asyncio.TimeoutError, httpx.TimeoutException):
            res = ProviderResult(**base, status=ProviderStatus.TIMEOUT, summary=f"No response within {timeout:.0f}s",
                                 error="timeout")
        except ProviderSignal as sig:
            res = ProviderResult(**base, status=sig.status, summary=str(sig) or sig.status.value, error=str(sig),
                                 raw_data=self.minimise(sig.raw) if sig.raw is not None else None)
        except Exception as exc:  # never let one provider crash the investigation
            log.exception("Provider %s crashed", self.slug)
            res = ProviderResult(**base, status=ProviderStatus.ERROR, summary="Internal provider error",
                                 error=f"{type(exc).__name__}: {exc}"[:300])
        res.duration_ms = int((time.monotonic() - start) * 1000)
        return res
