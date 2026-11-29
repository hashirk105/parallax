"""Provider registry. To add a source: subclass Provider in any module and append it to that module's PROVIDERS."""
from __future__ import annotations

from . import context, identity, phone, search, username
from .base import Provider

_ALL: list[type[Provider]] = [*phone.PROVIDERS, *search.PROVIDERS, *username.PROVIDERS,
                              *identity.PROVIDERS, *context.PROVIDERS]

REGISTRY: dict[str, Provider] = {}
for _cls in _ALL:
    if _cls.slug in REGISTRY:
        raise RuntimeError(f"Duplicate provider slug {_cls.slug}")
    REGISTRY[_cls.slug] = _cls()

CATEGORY_LABELS = {
    "phone": "Phone-number intelligence",
    "people": "People-related public sources",
    "username": "Username intelligence",
    "search": "Search engine & public web",
    "context": "Context & verification",
}


def get(slug: str) -> Provider:
    return REGISTRY[slug]


def all_key_names() -> list[str]:
    return sorted({k.name for p in REGISTRY.values() for k in p.keys})
