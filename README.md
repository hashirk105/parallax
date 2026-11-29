# Parallax

*Open-source intelligence workbench.* Parallax is a local web application for open-source investigation of phone numbers, usernames, email addresses, names and domains. It runs 20 integrated sources concurrently and records each result with its source and provenance. It then cross-checks the sources and exports PDF and Excel reports.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py                                          # opens http://127.0.0.1:8765/
```

Requires Python 3.10+. (The Python package is still named `osintwb` and data still lives in `~/.osint-workbench`, so existing cases and keys carry over.) The server binds to `127.0.0.1` only. It rejects requests with a foreign `Host` header (DNS rebinding) and state-changing requests that lack the app's client header (CSRF from other sites).

Tests (all HTTP is mocked, so they run offline):

```bash
python -m pytest -q
```

## Where data lives

| What | Where |
|---|---|
| Cases (SQLite), settings, logs, WhatsMyName cache | `~/.osint-workbench/` (override with `OSINTWB_DATA_DIR`) |
| API keys | OS keyring (Keychain / Credential Manager / Secret Service) when available, otherwise `secrets.json` with 0600 permissions. `OSINTWB_KEY_<NAME>` environment variables take precedence. |

Keys are never returned to the browser. They are scrubbed from logs, and `httpx` request logging is silenced because some APIs put the key in the URL. Cases can be deleted one at a time, all at once, or automatically after N days.

## Architecture

```
osintwb/
  models.py          unified result model (ProviderResult, Finding, Investigation, statuses, provenance)
  normalize.py       input validation, libphonenumber parsing, search variants, masking
  config.py          settings, SecretStore (keyring / env / 0600 file), log redaction
  providers/
    base.py          Provider interface: metadata, key check, timeout, HTTP→status mapping, data minimisation
    phone.py search.py username.py identity.py context.py   — the 20 providers
    __init__.py      registry (add a class to a module's PROVIDERS list to register it)
  engine.py          concurrent orchestration (semaphore), live result persistence, reruns, cancel
  analysis.py        cross-source corroboration, conflict detection, executive summary
  storage.py         SQLite store
  reports/           pdf_report.py (reportlab), excel_report.py (openpyxl), common.py
  app.py             FastAPI REST API + static UI
  static/            dashboard (vanilla JS, no external requests)
```

**Statuses:** success, partial, no_result, api_key_required, rate_limited, timeout, unavailable, unsupported, error. These come from the HTTP status codes (429/402 → rate limited, 401/403 → error, 5xx or network error → unavailable). A provider exception becomes `error`, never `success`.

**Provenance:** provider_reported, corroborated, investigator, analytical, unverified. A value is marked *corroborated* only when two sources from different upstream data families agree. PhoneInfoga's local scanner and libphonenumber count as one family. When sources disagree, a *conflict* observation is recorded.

### Adding a source

```python
class MySource(Provider):
    slug = "mysource"; name = "My Source"; category = "context"
    description = "..."; query_types = (QueryType.DOMAIN,); homepage = "https://..."
    keys = (KeySpec("mysource_key", "My Source key"),)
    async def execute(self, ctx):
        resp = await self.request(ctx, "GET", "https://api.example/x", params={"q": ctx.query},
                                  headers={"Authorization": f"Bearer {self.require_key(ctx, 'mysource_key')}"})
        if resp is None:
            return Outcome(summary="Not found")
        d = self.json_or_fail(resp)
        return Outcome(findings=[self.finding("context.x", "Label", d["value"], source_url=...)], raw=d)
```

Append it to the module's `PROVIDERS` list. It then appears in the UI, settings, key management and reports automatically.

## Integrated sources

| # | Source | Category | Query types | Integration | Key | Free tier / cost | Notes and limitations |
|---|---|---|---|---|---|---|---|
| 1 | libphonenumber (`phonenumbers`) | Phone | phone | Local library | – | Free (Apache-2.0) | Validity = numbering-plan match, not "in service". Carrier is the original block allocation. |
| 2 | Numverify (APILayer) | Phone | phone | REST: `api.apilayer.com/number_verification/validate` (apikey header) or legacy `apilayer.net/api/validate` | Yes | 100 req/month | Error 104 maps to rate_limited |
| 3 | Veriphone v3 | Phone | phone | REST `api.veriphone.io/v3/verify`, Bearer | Yes | Free credits | `current` mode = 10 credits, adds porting data |
| 4 | Abstract Phone Validation | Phone | phone | REST `phonevalidation.abstractapi.com/v1/` | Yes | 100 requests at signup | Parser tolerates the newer response shape; breach fields dropped |
| 5 | Twilio Lookup v2 | Phone | phone | REST `lookups.twilio.com/v2/PhoneNumbers/{n}`, Basic auth | SID + token | Basic free; Line Type Intelligence paid | |
| 6 | IPQualityScore Phone | Phone | phone | REST `/api/json/phone/{key}/{n}` | Yes | Free monthly allowance | **Subscriber name, city, ZIP and associated emails are discarded** |
| 7 | PhoneInfoga | Phone | phone | Self-hosted REST v2 (`/api/v2/scanners/{s}/run`) | – | GPL-3.0 | Off by default; run `docker run -p 5000:5000 sundowndev/phoneinfoga serve` |
| 8 | Brave Search API | Search | all | REST, `X-Subscription-Token` | Yes | Free monthly credits | |
| 9 | Tavily Search | Search | all | REST POST, Bearer | Yes | 1,000 credits/month | |
| 10 | SerpApi | Search | all | REST (Google/Bing/DDG/Yandex engines) | Yes | Small free plan | |
| 11 | SearXNG | Search | all | Self-hosted `/search?format=json` | – | AGPL-3.0 | Off by default; enable `json` in `search.formats` |
| 12 | Search pivot builder | Search | all | Local generator | – | Free | Produces manual-review links, not findings |
| 13 | WhatsMyName | Username | username | Open dataset (CC BY-SA 4.0) + async checker | – | Free | ~700 sites; bot-protected sites skipped by default; matches are *unverified* |
| 14 | GitHub Users API | Username | username | REST | Optional token | 60/h unauthenticated, 5,000/h with a token | |
| 15 | GitLab Users API | Username | username | REST | – | Free | |
| 16 | Hacker News API | Username | username | Firebase REST | – | Free | Usernames are case-sensitive |
| 17 | Gravatar Profiles v3 | People | email | REST, SHA-256 email hash | Optional | 1,000/h with a key | Primary address only |
| 18 | Have I Been Pwned v3 | Context | email | REST `breachedaccount` | Yes | Paid subscription | Sensitive breaches are not returned |
| 19 | Wayback Machine CDX | Context | domain | REST | – | Free | First/latest capture + sample of archived URLs |
| 20 | OpenCorporates | People | name | REST v0.4 companies + officers search | Yes | Free for open-data projects, otherwise paid | **Officer addresses, DOB, nationality and occupation are discarded**; officer matches are unverified |

### Deliberately excluded

* **Google Custom Search JSON API.** It is closed to new customers and is discontinued on 1 January 2027. Brave, Tavily, SerpApi and SearXNG cover web search instead.
* **Bing Web Search API.** Retired by Microsoft in 2025.
* **Reverse-lookup apps and people-search brokers** (Truecaller-style caller-ID databases, Whitepages/Spokeo/TruePeopleSearch scraping). They map numbers to names, home addresses and relatives. Most have no sanctioned API, and they would turn the tool into a way to locate individuals. The same principle drives the field stripping on IPQS and OpenCorporates.

## What was tested and what wasn't

* **Tested (offline, mocked HTTP; 35 tests):**
  * every provider's request construction, auth header and response parsing
  * the status mappings
  * WhatsMyName detection logic
  * data-minimisation stripping
  * engine concurrency, reruns, corroboration and conflict detection
  * persistence and deletion
  * the local-request guard
  * Excel formula-injection safety
  * PDF masking
* **UI:** checked in headless Chromium against a live server, on desktop and mobile widths, with no console errors.
* **Not tested against the live services.** The build sandbox has no internet access. The endpoints and payloads follow each vendor's current documentation, and the PhoneInfoga integration follows its published Swagger spec. Run one query per source with your own keys before relying on a source. Use the raw-response viewer to check what came back.

## Sample report

A fully worked example is in [`examples/`](examples/): a SOC fraud-triage of a number used in a text-message phishing campaign. See [`sample-report.pdf`](examples/sample-report.pdf) and [`sample-report.xlsx`](examples/sample-report.xlsx); regenerate them with `python examples/generate_sample_report.py`. The data is representative (no live API calls), and the number is from the reserved +1-XXX-555-01XX fictional range.

## Responsible use

Parallax is built for authorised, lawful open-source research: fraud triage, security investigations, journalism, and OSINT education. It is deliberately scoped to **public and provider-sanctioned sources only**. By design it does **not**:

- map a phone number to a subscriber's name, national ID, home address, or other SIMs (that data is held by regulators and carriers and is not lawfully reachable from OSINT);
- bypass authentication, access private accounts, or enumerate accounts against login flows;
- geolocate a live device.

Fields that stray into personal identity (subscriber name/city/ZIP from IPQualityScore; officer address and date of birth from OpenCorporates) are discarded before storage. Username and name matches are reported as *unverified* leads, never as identity claims. Every finding is attributed to its source, and reports can mask the investigated identifier.

You are responsible for having authorisation to investigate a given identifier and for complying with each source's terms of service and with applicable law (for example GDPR, CFAA, or Pakistan's PECA 2016).
