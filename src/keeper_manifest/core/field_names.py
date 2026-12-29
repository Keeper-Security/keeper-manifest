"""Keeper field-name normalization helpers."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core._unicode17 import (
    casefold_17,
    is_alnum_17,
    is_disallowed_category_17,
    nfc_17,
)


def has_disallowed_field_label_char(s: str) -> bool:
    """Return True when ``s`` contains control, format, surrogate, private, or unassigned chars."""
    return any(is_disallowed_category_17(ch) for ch in s)


def _fold_alnum_unicode(s: str) -> str:
    normalized = casefold_17(nfc_17(s).strip())
    return "".join(ch for ch in normalized if is_alnum_17(ch))


# UTS #39 Latin-confusable skeleton mapping (single-codepoint Cyrillic, Greek,
# and Latin lookalikes) used exclusively for reserved system marker detection.
# User-field identity stays strictly NFC via ``_fold_alnum_unicode``.
_RESERVED_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase & uppercase lookalikes
        "\u0430": "a",  # а
        "\u0410": "a",  # А
        "\u0432": "b",  # в
        "\u0412": "b",  # В
        "\u0441": "c",  # с
        "\u0421": "c",  # С
        "\u0501": "d",  # ԁ
        "\u0435": "e",  # е
        "\u0415": "e",  # Е
        "\u0433": "r",  # г
        "\u04bb": "h",  # һ
        "\u043d": "h",  # н
        "\u041d": "h",  # Н
        "\u0456": "i",  # і
        "\u0406": "i",  # І
        "\u0458": "j",  # ј
        "\u0408": "j",  # Ј
        "\u043a": "k",  # к
        "\u041a": "k",  # К
        "\u04cf": "l",  # ӏ
        "\u043c": "m",  # м
        "\u041c": "m",  # М
        "\u043e": "o",  # о
        "\u041e": "o",  # О
        "\u0440": "p",  # р
        "\u0420": "p",  # Р
        "\u051b": "q",  # ԛ
        "\u0455": "s",  # ѕ
        "\u0405": "s",  # Ѕ
        "\u0442": "t",  # т
        "\u0422": "t",  # Т
        "\u0443": "y",  # у
        "\u04ae": "y",  # Ү
        "\u0475": "v",  # ѵ
        "\u0474": "v",  # Ѵ
        "\u051d": "w",  # ԝ
        "\u0445": "x",  # х
        "\u0425": "x",  # Х
        "\u0437": "3",  # з
        # Greek lowercase & uppercase lookalikes
        "\u03b1": "a",  # α
        "\u0391": "a",  # Α
        "\u03b2": "b",  # β
        "\u0392": "b",  # Β
        "\u03f2": "c",  # ϲ
        "\u03f9": "c",  # Ϲ
        "\u03b5": "e",  # ε
        "\u0395": "e",  # Ε
        "\u0397": "h",  # Η
        "\u03b9": "i",  # ι
        "\u0399": "i",  # Ι
        "\u03ba": "k",  # κ
        "\u039a": "k",  # Κ
        "\u03bc": "m",  # μ
        "\u039c": "m",  # Μ
        "\u03bd": "v",  # ν
        "\u039d": "n",  # Ν
        "\u03bf": "o",  # ο
        "\u039f": "o",  # Ο
        "\u03c1": "p",  # ρ
        "\u03a1": "p",  # Ρ
        "\u03c4": "t",  # τ
        "\u03a4": "t",  # Τ
        "\u03c5": "u",  # υ
        "\u03a5": "y",  # Υ
        "\u03c7": "x",  # χ
        "\u03a7": "x",  # Χ
        "\u0396": "z",  # Ζ
        # Latin / symbol lookalikes
        "\u0131": "i",  # ı (dotless i)
        "\u0237": "j",  # ȷ (dotless j)
        "\u017f": "s",  # ſ (long s)
        "\u0261": "g",  # ɡ
        "\u0251": "a",  # ɑ
        "\u2113": "l",  # ℓ
    }
)


def fold_reserved_marker_key(s: str) -> str:
    """Fold ``s`` using NFKC + UTS #39 Latin-confusable skeleton for reserved-label checks."""
    nfkc = unicodedata.normalize("NFKC", s).strip()
    skeleton = casefold_17(nfkc).translate(_RESERVED_CONFUSABLE_MAP)
    return "".join(ch for ch in skeleton if is_alnum_17(ch))


def canonical_collision_key(raw: object) -> str:
    """Return Unicode-aware alphanumeric collision key, or ``""`` if empty/invalid.

    Returns ``""`` for non-strings, blank strings, strings containing disallowed
    invisible/control Unicode characters, or punctuation-only strings.
    """
    if not isinstance(raw, str):
        return ""
    if has_disallowed_field_label_char(raw):
        return ""
    normalized = nfc_17(raw).strip()
    if not normalized:
        return ""
    return "".join(ch for ch in casefold_17(normalized) if is_alnum_17(ch))


def extract_field_label(entry: Mapping[str, Any]) -> str | None:
    """Extract the first non-empty field label from ``label`` -> ``name`` -> ``key``."""
    for attr in ("label", "name", "key"):
        val = entry.get(attr)
        if isinstance(val, str):
            if val.strip():
                return val
            continue
        if val is not None:
            text = str(val)
            if text.strip():
                return text
    return None


def _field_name_candidates(name: Any) -> list[str]:
    if not isinstance(name, str):
        raw = str(name or "")
    else:
        raw = name
    normalized = nfc_17(raw).strip()
    if not normalized:
        return []
    candidates = [normalized]
    if normalized.startswith("$"):
        body = normalized[1:]
        if body:
            candidates.append(body)
        if ":" in body:
            field_type, label = body.split(":", 1)
            label_s = label.strip()
            type_s = field_type.strip()
            if label_s:
                candidates.append(label_s)
            if type_s:
                candidates.append(type_s)
    return candidates


def norm_field_name(name: Any) -> str:
    """Normalize a Keeper field label/type for tolerant Unicode-aware matching."""
    candidates = _field_name_candidates(name)
    raw = candidates[0] if candidates else ""
    if raw.startswith("$") and ":" in raw:
        field_type, label = raw[1:].split(":", 1)
        raw = label or field_type
    elif raw.startswith("$"):
        raw = raw[1:]
    return _fold_alnum_unicode(raw)


def field_name_variants(name: Any) -> set[str]:
    """Return non-empty normalized variants, including both sides of ``$type:label``."""
    out: set[str] = set()
    for candidate in _field_name_candidates(name):
        if not candidate:
            continue
        folded = _fold_alnum_unicode(candidate)
        if folded:
            out.add(folded)
    return out


def field_name_matches(left: Any, right: Any) -> bool:
    """Return true when two Keeper field names are literal or normalized matches."""
    left_raw = str(left or "").strip()
    right_raw = str(right or "").strip()
    if not left_raw or not right_raw:
        return False
    if left_raw == right_raw:
        return True
    left_variants = field_name_variants(left_raw)
    right_variants = field_name_variants(right_raw)
    if not left_variants or not right_variants:
        return False
    return bool(left_variants & right_variants)


def strict_field_name_matches(left: Any, right: Any) -> bool:
    """Match stored Keeper field labels strictly without ``$type:label`` splitting or invisible chars."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if has_disallowed_field_label_char(left) or has_disallowed_field_label_char(right):
        return False
    left_raw = nfc_17(left).strip()
    right_raw = nfc_17(right).strip()
    if not left_raw or not right_raw:
        return False
    return casefold_17(left_raw) == casefold_17(right_raw)
