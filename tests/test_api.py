"""End-to-end: API, engine concurrency, corroboration, persistence, reports, local-request guard."""
import io
import time

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from osintwb.app import app

H = {"X-OSINT-Client": "1"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app, base_url="http://127.0.0.1") as c:
        yield c


def wait(c, inv_id, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        d = c.get(f"/api/investigations/{inv_id}").json()
        if not d["running"] and d["status"] != "running":
            return d
        time.sleep(0.1)
    raise AssertionError("investigation did not finish")


def test_guard(client):
    assert client.post("/api/investigations", json={}).status_code == 403          # no client header
    with TestClient(app, base_url="http://evil.example") as c2:
        assert c2.get("/api/meta").status_code == 403                                 # DNS-rebinding host
    r = client.get("/")
    assert r.status_code == 200 and "Content-Security-Policy" in r.headers


def test_validation(client):
    r = client.post("/api/investigations", headers=H, json={"query_type": "phone", "query": "+1 2"})
    assert r.status_code == 422
    r = client.post("/api/investigations", headers=H, json={"query_type": "email", "query": "x@y.com", "providers": ["nope"]})
    assert r.status_code == 422


def test_secret_never_returned(client):
    r = client.put("/api/secrets/veriphone_api_key", headers=H, json={"value": "SUPERSECRETVALUE"})
    assert r.status_code == 200
    body = client.get("/api/providers").text
    assert "SUPERSECRETVALUE" not in body
    v = next(p for p in client.get("/api/providers").json() if p["slug"] == "veriphone")
    assert v["configured"] and v["key_status"]["veriphone_api_key"] == "file"


@respx.mock
def test_phone_investigation_end_to_end(client):
    respx.get("https://api.veriphone.io/v3/verify").mock(return_value=httpx.Response(200, json={
        "status": "success", "phone_valid": True, "phone_type": "fixed_line", "country": "United States", "country_code": "US",
        "e164": "+16502530000", "carrier": "Pacific Bell"}))
    client.put("/api/secrets/numverify_api_key", headers=H, json={"value": "numverifykey"})
    respx.get("https://api.apilayer.com/number_verification/validate").mock(return_value=httpx.Response(200, json={
        "valid": True, "country_code": "US", "country_name": "United States", "line_type": "mobile", "carrier": "Some Wireless"}))
    r = client.post("/api/investigations", headers=H, json={
        "query_type": "phone", "query": "(650) 253-0000", "default_region": "US", "title": "Test case",
        "scope": "Unit test", "providers": ["libphonenumber", "veriphone", "numverify", "brave_search", "dork_builder"]})
    assert r.status_code == 201, r.text
    d = wait(client, r.json()["id"])
    st = {k: v["status"] for k, v in d["results"].items()}
    assert st == {"libphonenumber": "success", "veriphone": "success", "numverify": "success",
                  "brave_search": "api_key_required", "dork_builder": "success"}
    cats = {a["category"]: a for a in d["analysis"]}
    assert "analysis.agreement" in cats                     # country agrees across 3 families
    assert "analysis.conflict" in cats                      # line type: fixed_line vs mobile
    corr = [f for f in d["results"]["veriphone"]["findings"] if f["provenance"] == "corroborated"]
    assert any(f["category"] == "phone.country" for f in corr)

    inv_id = d["id"]
    assert client.post(f"/api/investigations/{inv_id}/evidence", headers=H,
                       json={"title": "Screenshot of listing", "url": "https://example.com/x", "note": "saved"}).status_code == 201
    assert client.post(f"/api/investigations/{inv_id}/evidence", headers=H,
                       json={"title": "bad", "url": "javascript:alert(1)"}).status_code == 422
    assert client.post(f"/api/investigations/{inv_id}/findings", headers=H,
                       json={"label": "Called number", "value": "=HYPERLINK(\"http://x\")"}).status_code == 201
    assert client.patch(f"/api/investigations/{inv_id}", headers=H,
                        json={"notes": "Line\nTwo", "conclusion": "Number is a published business line."}).status_code == 200

    # rerun one provider
    assert client.post(f"/api/investigations/{inv_id}/rerun", headers=H, json={"providers": ["libphonenumber"]}).status_code == 200
    d = wait(client, inv_id)
    assert d["evidence"] and d["investigator_findings"] and d["notes"] == "Line\nTwo"

    # reports
    pdf = client.get(f"/api/investigations/{inv_id}/report.pdf?mask=1&analyst=Tester")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    open("/tmp/sample-report.pdf", "wb").write(pdf.content)
    x = client.get(f"/api/investigations/{inv_id}/report.xlsx?mask=0")
    assert x.status_code == 200
    open("/tmp/sample-report.xlsx", "wb").write(x.content)
    wb = load_workbook(io.BytesIO(x.content))
    assert wb.sheetnames == ["Investigation Summary", "Findings", "Analysis", "Provider Results", "Sources", "Evidence",
                             "Analyst Notes", "Provider Status"]
    ws = wb["Analyst Notes"]
    vals = [c.value for row in ws.iter_rows() for c in row if c.value]
    inj = next(v for v in vals if isinstance(v, str) and "HYPERLINK" in v)
    assert ws.cell(row=5, column=3).data_type == "s" and inj.startswith("=")   # stored as text, not a formula
    assert wb["Findings"].freeze_panes == "A2" and wb["Findings"].auto_filter.ref

    # masked PDF must not contain the raw number in text
    from pypdf import PdfReader
    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "6502530000" not in text.replace(" ", "").replace("-", "").replace("(", "").replace(")", "")

    # history + deletion
    assert any(i["id"] == inv_id for i in client.get("/api/investigations").json())
    assert client.delete(f"/api/investigations/{inv_id}", headers=H).status_code == 200
    assert client.get(f"/api/investigations/{inv_id}").status_code == 404


def test_provider_toggle_and_options(client):
    r = client.put("/api/providers/searxng", headers=H, json={"enabled": True, "options": {"base_url": "http://10.0.0.5:8080"}})
    assert r.status_code == 200 and r.json()["enabled"] and r.json()["option_values"]["base_url"] == "http://10.0.0.5:8080"
    assert client.put("/api/providers/searxng", headers=H, json={"options": {"base_url": "file:///etc"}}).status_code == 422
    assert client.put("/api/providers/veriphone", headers=H, json={"options": {"mode": "bogus"}}).status_code == 422
    assert client.put("/api/settings", headers=H, json={"max_concurrency": 99}).status_code == 422
    assert client.put("/api/settings", headers=H, json={"max_concurrency": 4}).json()["max_concurrency"] == 4


def test_clear_all(client):
    client.post("/api/investigations", headers=H, json={"query_type": "domain", "query": "example.org", "providers": ["dork_builder"]})
    time.sleep(0.3)
    assert client.delete("/api/investigations", headers=H).json()["deleted"] >= 1
    assert client.get("/api/investigations").json() == []
