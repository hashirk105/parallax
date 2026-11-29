"""Settings (non-secret, JSON on disk) and secrets (OS keyring, env vars, or a 0600 fallback file)."""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger("osintwb.config")

DATA_DIR = Path(os.environ.get("OSINTWB_DATA_DIR", Path.home() / ".osint-workbench")).expanduser()
SETTINGS_FILE = DATA_DIR / "settings.json"
SECRETS_FILE = DATA_DIR / "secrets.json"
DB_FILE = DATA_DIR / "investigations.db"
CACHE_DIR = DATA_DIR / "cache"
LOG_FILE = DATA_DIR / "osintwb.log"

KEYRING_SERVICE = "osint-workbench"
ENV_PREFIX = "OSINTWB_KEY_"

DEFAULT_SETTINGS: dict[str, Any] = {
    "max_concurrency": 6,            # providers running at the same time
    "default_timeout": 20,           # seconds per provider unless the provider overrides
    "retain_raw_data": True,         # keep (minimised) raw provider payloads in saved investigations
    "raw_data_max_bytes": 60_000,
    "retention_days": 0,             # 0 = keep until deleted; otherwise purge older investigations at startup
    "mask_identifiers_in_reports": True,
    "default_region": "US",
    "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "providers": {},                 # slug -> {"enabled": bool, "options": {...}}
}


def ensure_dirs() -> None:
    for d in (DATA_DIR, CACHE_DIR):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


class Settings:
    def __init__(self, path: Path = SETTINGS_FILE):
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, Any] = json.loads(json.dumps(DEFAULT_SETTINGS))
        self.load()

    def load(self) -> None:
        if self.path.exists():
            try:
                stored = json.loads(self.path.read_text("utf-8"))
                self._data.update({k: v for k, v in stored.items() if k in DEFAULT_SETTINGS})
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("Could not read settings file (%s); using defaults", exc)

    def save(self) -> None:
        with self._lock:
            ensure_dirs()
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, indent=2), "utf-8")
            tmp.replace(self.path)

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def public(self) -> dict[str, Any]:
        return {k: v for k, v in self._data.items() if k != "providers"}

    def update(self, values: dict[str, Any]) -> None:
        validators = {
            "max_concurrency": lambda v: 1 <= int(v) <= 32,
            "default_timeout": lambda v: 3 <= int(v) <= 300,
            "raw_data_max_bytes": lambda v: 0 <= int(v) <= 2_000_000,
            "retention_days": lambda v: 0 <= int(v) <= 3650,
            "retain_raw_data": lambda v: isinstance(v, bool),
            "mask_identifiers_in_reports": lambda v: isinstance(v, bool),
            "default_region": lambda v: isinstance(v, str) and re.fullmatch(r"[A-Z]{2}", v) is not None,
            "user_agent": lambda v: isinstance(v, str) and 0 < len(v) < 400,
        }
        for k, v in values.items():
            if k not in validators:
                raise ValueError(f"Unknown or read-only setting: {k}")
            if not validators[k](v):
                raise ValueError(f"Invalid value for {k}")
            if isinstance(DEFAULT_SETTINGS[k], int) and not isinstance(DEFAULT_SETTINGS[k], bool):
                v = int(v)
            self._data[k] = v
        self.save()

    # provider configuration -------------------------------------------------
    def provider_conf(self, slug: str) -> dict[str, Any]:
        return self._data["providers"].setdefault(slug, {})

    def set_provider(self, slug: str, enabled: bool | None = None, options: dict[str, Any] | None = None) -> None:
        conf = self.provider_conf(slug)
        if enabled is not None:
            conf["enabled"] = bool(enabled)
        if options is not None:
            conf.setdefault("options", {}).update(options)
        self.save()


class SecretStore:
    """Resolves API keys. Order: environment variable > OS keyring > fallback file.

    Values are never returned to the browser; the UI only sees whether a key is configured
    and where it came from.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keyring = None
        try:
            import keyring  # type: ignore
            from keyring.backends import fail  # type: ignore

            kr = keyring.get_keyring()
            name = type(kr).__name__.lower()
            if not isinstance(kr, fail.Keyring) and "plaintext" not in name and "null" not in name:
                self._keyring = keyring
        except Exception:  # keyring missing or no usable backend
            self._keyring = None
        self._file_cache: dict[str, str] | None = None

    @property
    def backend(self) -> str:
        return "os-keyring" if self._keyring else "file-0600"

    @staticmethod
    def env_name(name: str) -> str:
        return ENV_PREFIX + re.sub(r"[^A-Z0-9]", "_", name.upper())

    def _read_file(self) -> dict[str, str]:
        if self._file_cache is None:
            try:
                self._file_cache = json.loads(SECRETS_FILE.read_text("utf-8")) if SECRETS_FILE.exists() else {}
            except (OSError, json.JSONDecodeError):
                self._file_cache = {}
        return self._file_cache

    def _write_file(self, data: dict[str, str]) -> None:
        ensure_dirs()
        fd = os.open(SECRETS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.chmod(SECRETS_FILE, 0o600)
        self._file_cache = data

    def get(self, name: str) -> str | None:
        env = os.environ.get(self.env_name(name))
        if env:
            return env
        if self._keyring:
            try:
                val = self._keyring.get_password(KEYRING_SERVICE, name)
                if val:
                    return val
            except Exception as exc:
                log.warning("Keyring read failed for %s: %s", name, type(exc).__name__)
        return self._read_file().get(name) or None

    def source(self, name: str) -> str | None:
        if os.environ.get(self.env_name(name)):
            return "environment"
        if self._keyring:
            try:
                if self._keyring.get_password(KEYRING_SERVICE, name):
                    return "os-keyring"
            except Exception:
                pass
        if self._read_file().get(name):
            return "file"
        return None

    def set(self, name: str, value: str) -> None:
        value = value.strip()
        if not value or len(value) > 4096 or any(c in value for c in "\r\n\x00"):
            raise ValueError("Invalid secret value")
        with self._lock:
            if self._keyring:
                self._keyring.set_password(KEYRING_SERVICE, name, value)
            else:
                data = dict(self._read_file())
                data[name] = value
                self._write_file(data)
        REDACTOR.add(value)

    def delete(self, name: str) -> None:
        with self._lock:
            if self._keyring:
                try:
                    self._keyring.delete_password(KEYRING_SERVICE, name)
                except Exception:
                    pass
            data = dict(self._read_file())
            if name in data:
                del data[name]
                self._write_file(data)

    def all_values(self, names: list[str]) -> list[str]:
        return [v for v in (self.get(n) for n in names) if v]


class Redactor(logging.Filter):
    """Masks known secret values and common credential query parameters in log output."""

    PARAM_RE = re.compile(r"(?i)((?:api[_-]?key|access_key|apikey|key|token|api_token|auth)=)[^&\s\"']+")

    def __init__(self) -> None:
        super().__init__()
        self._secrets: set[str] = set()

    def add(self, value: str) -> None:
        if value and len(value) >= 6:
            self._secrets.add(value)

    def scrub(self, text: str) -> str:
        for s in self._secrets:
            text = text.replace(s, "***")
        return self.PARAM_RE.sub(r"\1***", text)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        record.msg = self.scrub(msg)
        record.args = ()
        return True


REDACTOR = Redactor()


def setup_logging(level: int = logging.INFO) -> None:
    ensure_dirs()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    for handler in (logging.StreamHandler(), logging.FileHandler(LOG_FILE, encoding="utf-8")):
        handler.setFormatter(fmt)
        handler.addFilter(REDACTOR)
        root.addHandler(handler)
    # httpx logs full request URLs (which can contain keys) at INFO
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
