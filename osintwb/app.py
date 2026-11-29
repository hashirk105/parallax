"""FastAPI application: REST API + static dashboard."""
from __future__ import annotations

import logging
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import phonenumbers
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .config import REDACTOR, SecretStore, Settings, ensure_dirs, setup_logging
from .engine import Engine
from .models import Confidence, Evidence, Finding, Investigation, Provenance, ProviderStatus, QueryType
from .normalize import QueryValidationError, normalize_query, parse_phone
from .providers import CATEGORY_LABELS, REGISTRY, all_key_names
from .reports import build_excel, build_pdf
from .storage import Store

log = logging.getLogger("osintwb.app")
STATIC = Path(__file__).parent / "static"
ALLOWED_HOSTS = {h.strip() for h in os.environ.get("OSINTWB_ALLOWED_HOSTS", "127.0.0.1,localhost,[::1]").split(",")}


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_dirs()
    setup_logging()
    app.state.settings = Settings()
    app.state.secrets = SecretStore()
    for v in app.state.secrets.all_values(all_key_names()):
        REDACTOR.add(v)
    app.state.store = Store()
    purged = app.state.store.purge_older_than(int(app.state.settings.get("retention_days")))
    if purged:
        log.info("Retention policy purged %d investigation(s)", purged)
    app.state.engine = Engine(app.state.settings, app.state.secrets, app.state.store)
    log.info("Parallax %s started; %d providers; secrets backend: %s", __version__, len(REGISTRY),
             app.state.secrets.backend)
    yield
    await app.state.engine.close()


app = FastAPI(title="Parallax", version=__version__, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)


@app.middleware("http")
async def local_guard(request: Request, call_next):
    """Mitigate DNS-rebinding and cross-site request forgery against this local service."""
    raw_host = request.headers.get("host") or ""
    host = raw_host.split("]")[0] + "]" if raw_host.startswith("[") else raw_host.split(":")[0]
    if "*" not in ALLOWED_HOSTS and host not in ALLOWED_HOSTS:
        return JSONResponse({"detail": "Host not allowed"}, status_code=403)
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-osint-client") != "1":
        return JSONResponse({"detail": "Missing client header"}, status_code=403)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; "
                                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
    return resp


def S(request: Request):
    return request.app.state


def load(request: Request, inv_id: str) -> Investigation:
    inv = S(request).engine.load(inv_id)
    if not inv:
        raise HTTPException(404, "Investigation not found")
    return inv


def save(request: Request, inv: Investigation) -> None:
    S(request).store.save(inv)


# ------------------------------------------------------------------------------- meta
@app.get("/api/meta")
async def meta(request: Request):
    regions = sorted(phonenumbers.SUPPORTED_REGIONS)
    return {
        "version": __version__,
        "query_types": [q.value for q in QueryType],
        "statuses": [s.value for s in ProviderStatus],
        "provenance": [p.value for p in Provenance],
        "categories": CATEGORY_LABELS,
        "regions": [{"code": r, "calling_code": phonenumbers.country_code_for_region(r)} for r in regions],
        "secrets_backend": S(request).secrets.backend,
    }


@app.get("/api/phone/preview")
async def phone_preview(number: str, region: str | None = None):
    try:
        return parse_phone(number, region).as_dict()
    except QueryValidationError as exc:
        raise HTTPException(422, str(exc))


# ------------------------------------------------------------------------------- providers
def provider_view(request: Request, slug: str) -> dict[str, Any]:
    p = REGISTRY[slug]
    st = S(request)
    d = p.describe()
    d["enabled"] = st.engine.provider_enabled(slug)
    d["option_values"] = {o.name: st.engine.provider_options(slug).get(o.name, o.default) for o in p.options}
    d["key_status"] = {k.name: st.secrets.source(k.name) for k in p.keys}
    d["configured"] = all(d["key_status"][k.name] or k.optional for k in p.keys)
    return d


@app.get("/api/providers")
async def list_providers(request: Request):
    return [provider_view(request, s) for s in REGISTRY]


class ProviderUpdate(BaseModel):
    enabled: bool | None = None
    options: dict[str, Any] | None = None


@app.put("/api/providers/{slug}")
async def update_provider(slug: str, body: ProviderUpdate, request: Request):
    if slug not in REGISTRY:
        raise HTTPException(404, "Unknown provider")
    p = REGISTRY[slug]
    opts = None
    if body.options is not None:
        specs = {o.name: o for o in p.options}
        opts = {}
        for k, v in body.options.items():
            if k not in specs:
                raise HTTPException(422, f"Unknown option {k}")
            spec = specs[k]
            if spec.choices and v not in spec.choices:
                raise HTTPException(422, f"{k} must be one of {spec.choices}")
            if isinstance(spec.default, bool):
                v = bool(v)
            elif isinstance(spec.default, int):
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise HTTPException(422, f"{k} must be an integer")
            else:
                v = str(v)[:500]
                if k == "base_url" and v and not re.match(r"^https?://", v):
                    raise HTTPException(422, "base_url must start with http:// or https://")
            opts[k] = v
    S(request).settings.set_provider(slug, body.enabled, opts)
    return provider_view(request, slug)


class SecretBody(BaseModel):
    value: str = Field(min_length=1, max_length=4096)


@app.put("/api/secrets/{name}")
async def set_secret(name: str, body: SecretBody, request: Request):
    if name not in all_key_names():
        raise HTTPException(404, "Unknown key name")
    try:
        S(request).secrets.set(name, body.value)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"name": name, "source": S(request).secrets.source(name)}


@app.delete("/api/secrets/{name}")
async def delete_secret(name: str, request: Request):
    if name not in all_key_names():
        raise HTTPException(404, "Unknown key name")
    S(request).secrets.delete(name)
    return {"name": name, "source": S(request).secrets.source(name)}


# ------------------------------------------------------------------------------- settings
@app.get("/api/settings")
async def get_settings(request: Request):
    return S(request).settings.public()


@app.put("/api/settings")
async def put_settings(values: dict[str, Any], request: Request):
    try:
        S(request).settings.update(values)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc))
    return S(request).settings.public()


# ------------------------------------------------------------------------------- investigations
class NewInvestigation(BaseModel):
    title: str = Field(default="", max_length=200)
    query_type: QueryType
    query: str = Field(min_length=1, max_length=256)
    default_region: str | None = Field(default=None, max_length=2)
    providers: list[str] | None = None
    scope: str = Field(default="", max_length=4000)
    notes: str = Field(default="", max_length=50000)


@app.post("/api/investigations", status_code=201)
async def create_investigation(body: NewInvestigation, request: Request):
    st = S(request)
    region = (body.default_region or st.settings.get("default_region") or "").upper() or None
    try:
        normalized, meta_ = normalize_query(body.query_type, body.query, region)
    except QueryValidationError as exc:
        raise HTTPException(422, str(exc))
    if body.providers is not None:
        unknown = [p for p in body.providers if p not in REGISTRY]
        if unknown:
            raise HTTPException(422, f"Unknown providers: {unknown}")
    inv = Investigation(title=body.title.strip() or f"{body.query_type.value.title()} investigation",
                        query_type=body.query_type, query_input=body.query.strip(), query=normalized,
                        default_region=region, normalization=meta_, scope=body.scope, notes=body.notes)
    inv.providers_requested = [s for s in st.engine.providers_for(inv, body.providers) if REGISTRY[s].supports(inv.query_type)]
    if not inv.providers_requested:
        raise HTTPException(422, "No enabled provider supports this query type")
    st.engine.start(inv)
    return {"id": inv.id}


@app.get("/api/investigations")
async def list_investigations(request: Request):
    return S(request).store.list()


@app.delete("/api/investigations")
async def clear_investigations(request: Request):
    return {"deleted": S(request).store.clear()}


@app.get("/api/investigations/{inv_id}")
async def get_investigation(inv_id: str, request: Request):
    inv = load(request, inv_id)
    d = inv.model_dump(mode="json")
    d["running"] = S(request).engine.is_running(inv_id)
    return d


class InvestigationPatch(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=50000)
    scope: str | None = Field(default=None, max_length=4000)
    conclusion: str | None = Field(default=None, max_length=20000)


@app.patch("/api/investigations/{inv_id}")
async def patch_investigation(inv_id: str, body: InvestigationPatch, request: Request):
    inv = load(request, inv_id)
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(inv, k, v)
    save(request, inv)
    return {"ok": True}


@app.delete("/api/investigations/{inv_id}")
async def delete_investigation(inv_id: str, request: Request):
    S(request).engine.cancel(inv_id)
    if not S(request).store.delete(inv_id):
        raise HTTPException(404, "Investigation not found")
    return {"ok": True}


@app.post("/api/investigations/{inv_id}/cancel")
async def cancel_investigation(inv_id: str, request: Request):
    return {"cancelled": S(request).engine.cancel(inv_id)}


class Rerun(BaseModel):
    providers: list[str]


@app.post("/api/investigations/{inv_id}/rerun")
async def rerun(inv_id: str, body: Rerun, request: Request):
    inv = load(request, inv_id)
    bad = [p for p in body.providers if p not in REGISTRY or not REGISTRY[p].supports(inv.query_type)]
    if bad or not body.providers:
        raise HTTPException(422, f"Invalid providers: {bad}")
    try:
        S(request).engine.rerun(inv, body.providers)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    return {"ok": True}


class EvidenceIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    url: str | None = Field(default=None, max_length=2000)
    note: str = Field(default="", max_length=5000)
    finding_id: str | None = Field(default=None, max_length=40)


@app.post("/api/investigations/{inv_id}/evidence", status_code=201)
async def add_evidence(inv_id: str, body: EvidenceIn, request: Request):
    inv = load(request, inv_id)
    if body.url and not re.match(r"^https?://", body.url):
        raise HTTPException(422, "Evidence URL must be http(s)")
    ev = Evidence(**body.model_dump())
    inv.evidence.append(ev)
    save(request, inv)
    return ev.model_dump()


@app.delete("/api/investigations/{inv_id}/evidence/{ev_id}")
async def delete_evidence(inv_id: str, ev_id: str, request: Request):
    inv = load(request, inv_id)
    inv.evidence = [e for e in inv.evidence if e.id != ev_id]
    save(request, inv)
    return {"ok": True}


class FindingIn(BaseModel):
    label: str = Field(min_length=1, max_length=300)
    value: str = Field(min_length=1, max_length=5000)
    source_url: str | None = Field(default=None, max_length=2000)
    note: str = Field(default="", max_length=5000)
    confidence: Confidence = Confidence.MEDIUM


@app.post("/api/investigations/{inv_id}/findings", status_code=201)
async def add_finding(inv_id: str, body: FindingIn, request: Request):
    inv = load(request, inv_id)
    if body.source_url and not re.match(r"^https?://", body.source_url):
        raise HTTPException(422, "Source URL must be http(s)")
    f = Finding(category="investigator.note", label=body.label, value=body.value, provider="investigator",
                provenance=Provenance.INVESTIGATOR, confidence=body.confidence, source_url=body.source_url,
                note=body.note or None)
    inv.investigator_findings.append(f)
    save(request, inv)
    return f.model_dump()


@app.delete("/api/investigations/{inv_id}/findings/{fid}")
async def delete_finding(inv_id: str, fid: str, request: Request):
    inv = load(request, inv_id)
    inv.investigator_findings = [f for f in inv.investigator_findings if f.id != fid]
    save(request, inv)
    return {"ok": True}


# ------------------------------------------------------------------------------- reports
def _mask(request: Request, mask: int | None) -> bool:
    return bool(S(request).settings.get("mask_identifiers_in_reports")) if mask is None else bool(mask)


@app.get("/api/investigations/{inv_id}/report.pdf")
async def report_pdf(inv_id: str, request: Request, mask: int | None = None, analyst: str = "", organization: str = "",
               classification: str = "UNVERIFIED OSINT — AUTHORISED USE ONLY"):
    inv = load(request, inv_id)
    data = await run_in_threadpool(build_pdf, inv.model_copy(deep=True), _mask(request, mask), analyst[:120],
                                   organization[:120], classification[:120] or "OSINT")
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{inv.id}-report.pdf"'})


@app.get("/api/investigations/{inv_id}/report.xlsx")
async def report_xlsx(inv_id: str, request: Request, mask: int | None = None):
    inv = load(request, inv_id)
    data = await run_in_threadpool(build_excel, inv.model_copy(deep=True), _mask(request, mask))
    return Response(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{inv.id}-report.xlsx"'})


# ------------------------------------------------------------------------------- static UI
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC / "index.html")
