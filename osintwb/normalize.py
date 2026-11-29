"""Input validation, normalisation and identifier masking."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat, PhoneNumberType
from phonenumbers import carrier as pn_carrier
from phonenumbers import geocoder as pn_geocoder
from phonenumbers import timezone as pn_timezone

from .models import QueryType

MAX_QUERY_LEN = 256

NUMBER_TYPE_NAMES = {
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}


class QueryValidationError(ValueError):
    pass


@dataclass
class PhoneInfo:
    e164: str
    international: str
    national: str
    country_code: int
    national_number: str
    region: str | None
    country_name: str | None
    is_possible: bool
    is_valid: bool
    number_type: str
    description: str | None
    original_carrier: str | None
    timezones: list[str] = field(default_factory=list)

    @property
    def digits(self) -> str:
        return self.e164.lstrip("+")

    def search_variants(self) -> list[str]:
        """Formats in which the number is commonly written on public web pages."""
        nat_digits = re.sub(r"\D", "", self.national)
        variants = [self.e164, self.international, self.national, nat_digits]
        out: list[str] = []
        for v in variants:
            if v and v not in out:
                out.append(v)
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "e164": self.e164, "international": self.international, "national": self.national,
            "country_code": self.country_code, "national_number": self.national_number,
            "region": self.region, "country_name": self.country_name, "is_possible": self.is_possible, "is_valid": self.is_valid,
            "number_type": self.number_type, "description": self.description,
            "original_carrier": self.original_carrier, "timezones": self.timezones,
        }


def parse_phone(raw: str, default_region: str | None = None) -> PhoneInfo:
    raw = (raw or "").strip()
    if not raw or len(raw) > 40:
        raise QueryValidationError("Phone number is empty or too long")
    if not re.fullmatch(r"[0-9+().\-\s/x#*ext]+", raw, flags=re.I):
        raise QueryValidationError("Phone number contains unexpected characters")
    region = (default_region or "").upper() or None
    if raw.startswith("00"):
        raw = "+" + raw[2:]
    try:
        num = phonenumbers.parse(raw, None if raw.startswith("+") else region)
    except NumberParseException as exc:
        raise QueryValidationError(f"Could not parse phone number: {exc}") from exc
    region_code = phonenumbers.region_code_for_number(num)
    return PhoneInfo(
        e164=phonenumbers.format_number(num, PhoneNumberFormat.E164),
        international=phonenumbers.format_number(num, PhoneNumberFormat.INTERNATIONAL),
        national=phonenumbers.format_number(num, PhoneNumberFormat.NATIONAL),
        country_code=num.country_code,
        national_number=str(num.national_number),
        region=region_code if region_code and region_code != "ZZ" else None,
        country_name=pn_geocoder.country_name_for_number(num, "en") or None,
        is_possible=phonenumbers.is_possible_number(num),
        is_valid=phonenumbers.is_valid_number(num),
        number_type=NUMBER_TYPE_NAMES.get(phonenumbers.number_type(num), "unknown"),
        description=pn_geocoder.description_for_number(num, "en") or None,
        original_carrier=pn_carrier.name_for_number(num, "en") or None,
        timezones=[t for t in pn_timezone.time_zones_for_number(num) if t != "Etc/Unknown"],
    )


USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def normalize_query(query_type: QueryType, raw: str, default_region: str | None = None) -> tuple[str, dict[str, Any]]:
    """Return (normalised query, metadata). Raises QueryValidationError."""
    raw = (raw or "").strip()
    if not raw:
        raise QueryValidationError("Query is empty")
    if len(raw) > MAX_QUERY_LEN:
        raise QueryValidationError("Query is too long")
    if any(ord(c) < 32 for c in raw):
        raise QueryValidationError("Query contains control characters")

    if query_type == QueryType.PHONE:
        info = parse_phone(raw, default_region)
        if not info.is_possible:
            raise QueryValidationError("Number length is not possible for its country code")
        return info.e164, {"phone": info.as_dict(), "variants": info.search_variants()}
    if query_type == QueryType.USERNAME:
        u = raw.lstrip("@")
        if not USERNAME_RE.fullmatch(u):
            raise QueryValidationError("Username may contain letters, digits, '.', '_' and '-' only (max 64)")
        return u, {"variants": [u]}
    if query_type == QueryType.EMAIL:
        e = raw.lower()
        if not EMAIL_RE.fullmatch(e):
            raise QueryValidationError("Not a valid email address")
        return e, {"variants": [e]}
    if query_type == QueryType.DOMAIN:
        candidate = raw if "://" in raw else "http://" + raw
        host = (urlparse(candidate).hostname or "").lower().rstrip(".")
        if not DOMAIN_RE.fullmatch(host):
            raise QueryValidationError("Not a valid domain or URL")
        return host, {"variants": [host], "input_url": raw}
    if query_type == QueryType.NAME:
        name = re.sub(r"\s+", " ", raw)
        if len(name) < 3:
            raise QueryValidationError("Name is too short")
        return name, {"variants": [name]}
    raise QueryValidationError("Unsupported query type")


def mask_identifier(query_type: QueryType | str, value: str) -> str:
    qt = QueryType(query_type)
    if not value:
        return value
    if qt == QueryType.PHONE:
        digits = re.sub(r"\D", "", value)
        if len(digits) <= 4:
            return "•" * len(digits)
        return "+" + digits[:2] + "•" * (len(digits) - 4) + digits[-2:]
    if qt == QueryType.EMAIL and "@" in value:
        local, _, dom = value.partition("@")
        parts = dom.split(".")
        return f"{local[:1]}•••@{parts[0][:1]}•••." + ".".join(parts[1:])
    if qt == QueryType.USERNAME:
        return value[:2] + "•" * max(1, len(value) - 2)
    if qt == QueryType.NAME:
        return " ".join(p[:1] + "•" * max(1, len(p) - 1) for p in value.split())
    return value  # domains are not personal identifiers


def safe_text(value: Any, limit: int = 2000) -> str:
    s = "" if value is None else str(value)
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return s[:limit]
