"""Investigation orchestrator: runs enabled providers concurrently and records each result as it lands."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

from . import analysis
from .config import Settings, SecretStore
from .models import Investigation, Provenance, ProviderResult, ProviderStatus, utcnow_iso
from .providers import REGISTRY
from .providers.base import RunContext
from .storage import Store

log = logging.getLogger("osintwb.engine")


class Engine:
    def __init__(self, settings: Settings, secrets: SecretStore, store: Store):
        self.settings = settings
        self.secrets = secrets
        self.store = store
        self._client: httpx.AsyncClient | None = None
        self._tasks: dict[str, asyncio.Task] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._live: dict[str, Investigation] = {}   # in-memory copies of running investigations

    def load(self, inv_id: str) -> Investigation | None:
        return self._live.get(inv_id) or self.store.get(inv_id)

    async def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                limits=httpx.Limits(max_connections=64, max_keepalive_connections=16),
                follow_redirects=False, trust_env=True)
        return self._client

    async def close(self) -> None:
        for t in self._tasks.values():
            t.cancel()
        if self._client:
            await self._client.aclose()

    # ----------------------------------------------------------------------- helpers
    def provider_enabled(self, slug: str) -> bool:
        conf = self.settings.provider_conf(slug)
        return conf.get("enabled", REGISTRY[slug].default_enabled)

    def provider_options(self, slug: str) -> dict[str, Any]:
        return dict(self.settings.provider_conf(slug).get("options", {}))

    def providers_for(self, inv: Investigation, requested: list[str] | None) -> list[str]:
        slugs = requested or [s for s, p in REGISTRY.items() if self.provider_enabled(s) and p.supports(inv.query_type)]
        return [s for s in slugs if s in REGISTRY]

    def _minimise_raw(self, r: ProviderResult) -> None:
        if not self.settings.get("retain_raw_data"):
            r.raw_data = None
            return
        if r.raw_data is None:
            return
        limit = int(self.settings.get("raw_data_max_bytes"))
        blob = json.dumps(r.raw_data, default=str)
        if len(blob) > limit:
            r.raw_data = {"truncated": True, "original_bytes": len(blob), "preview": blob[:limit]}

    # ----------------------------------------------------------------------- execution
    def start(self, inv: Investigation) -> None:
        for slug in inv.providers_requested:
            inv.results[slug] = ProviderResult(provider=slug, provider_name=REGISTRY[slug].name, query=inv.query,
                                               query_type=inv.query_type, status=ProviderStatus.PENDING)
        self.store.save(inv)
        self._locks[inv.id] = asyncio.Lock()
        self._live[inv.id] = inv
        self._tasks[inv.id] = asyncio.create_task(self._run(inv.id, inv.providers_requested, inv))

    def is_running(self, inv_id: str) -> bool:
        t = self._tasks.get(inv_id)
        return bool(t and not t.done())

    def cancel(self, inv_id: str) -> bool:
        t = self._tasks.get(inv_id)
        if t and not t.done():
            t.cancel()
            return True
        return False

    def rerun(self, inv: Investigation, slugs: list[str]) -> None:
        if self.is_running(inv.id):
            raise RuntimeError("Investigation is still running")
        inv.status = "running"
        for s in slugs:
            inv.results[s] = ProviderResult(provider=s, provider_name=REGISTRY[s].name, query=inv.query,
                                            query_type=inv.query_type, status=ProviderStatus.PENDING)
            if s not in inv.providers_requested:
                inv.providers_requested.append(s)
        self.store.save(inv)
        self._locks.setdefault(inv.id, asyncio.Lock())
        self._live[inv.id] = inv
        self._tasks[inv.id] = asyncio.create_task(self._run(inv.id, slugs, inv))

    async def _run(self, inv_id: str, slugs: list[str], inv: Investigation) -> None:
        sem = asyncio.Semaphore(int(self.settings.get("max_concurrency")))
        client = await self.client()
        lock = self._locks[inv_id]

        async def one(slug: str) -> None:
            prov = REGISTRY[slug]
            async with sem:
                async with lock:
                    inv.results[slug].status = ProviderStatus.RUNNING
                    self.store.save(inv)
                ctx = RunContext(query=inv.query, query_type=inv.query_type, meta=inv.normalization, client=client,
                                 secret=self.secrets.get, options=self.provider_options(slug),
                                 user_agent=self.settings.get("user_agent"),
                                 timeout=float(self.settings.get("default_timeout")))
                res = await prov.run(ctx)
            self._minimise_raw(res)
            async with lock:
                inv.results[slug] = res
                self.store.save(inv)
            log.info("[%s] %s -> %s (%s ms, %d findings)", inv_id, slug, res.status.value, res.duration_ms, len(res.findings))

        try:
            await asyncio.gather(*(one(s) for s in slugs))
            inv.status = "completed"
        except asyncio.CancelledError:
            inv.status = "cancelled"
            for r in inv.results.values():
                if r.status in (ProviderStatus.PENDING, ProviderStatus.RUNNING):
                    r.status = ProviderStatus.ERROR
                    r.summary = r.error = "Cancelled by investigator"
        finally:
            # reset provenance before re-analysing so reruns stay consistent
            for r in inv.results.values():
                for f in r.findings:
                    if f.attributes.pop("corroborated_by", None) is not None:
                        f.provenance = Provenance.PROVIDER_REPORTED
            inv.analysis = analysis.corroborate(inv)
            inv.completed_at = utcnow_iso()
            async with lock:
                self.store.save(inv)
            self._live.pop(inv_id, None)
