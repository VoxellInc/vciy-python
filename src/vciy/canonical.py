"""RFC 8785 (JSON Canonicalization Scheme) and SHA-256 receipt digests.

Matches the client-side WebCrypto SHA-256 receipt verifier at https://vciy.com/verify
and VDR canonical evidence serialization (`canonicalJSON` in verify-vdr-export.mjs).
"""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from typing import Any


def _utf16_sort_key(text: str) -> bytes:
    """RFC 8785 Section 3.2.3 key ordering by UTF-16BE code units."""
    return text.encode("utf-16-be")


def _format_jcs_number(num: int | float) -> str:
    """RFC 8785 / ECMAScript Number::toString serialization."""
    if isinstance(num, bool):
        raise TypeError("booleans must be formatted before numbers")
    if isinstance(num, int):
        return str(num)
    if not math.isfinite(num):
        raise ValueError(f"RFC 8785 canonical JSON rejects non-finite float: {num!r}")
    if num == 0.0:
        return "0"

    sign = "-" if num < 0 else ""
    abs_val = abs(num)

    # Shortest round-tripping decimal digits via Python's David Gay / Ryū repr
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e")
        digits = mantissa_str.replace(".", "")
        dot_pos = mantissa_str.find(".")
        frac_len = 0 if dot_pos == -1 else len(mantissa_str) - dot_pos - 1
        exponent_n = int(exp_str) - frac_len + len(digits)
    else:
        if "." in raw:
            int_part, frac_part = raw.split(".")
            if int_part == "0":
                stripped = frac_part.lstrip("0")
                leading_zeros = len(frac_part) - len(stripped)
                digits = stripped.rstrip("0")
                exponent_n = -leading_zeros
            else:
                combined = (int_part + frac_part).rstrip("0")
                digits = combined
                exponent_n = len(int_part)
        else:
            digits = raw.rstrip("0")
            exponent_n = len(raw)

    k = len(digits)
    # ECMAScript 7.1.12.1 Number::toString rules (RFC 8785 Section 3.2.2.3)
    if k <= exponent_n <= 21:
        body = digits + ("0" * (exponent_n - k))
    elif 0 < exponent_n <= 21:
        body = digits[:exponent_n] + "." + digits[exponent_n:]
    elif -6 < exponent_n <= 0:
        body = "0." + ("0" * (-exponent_n)) + digits
    else:
        exp_val = exponent_n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        mant = digits if k == 1 else (digits[0] + "." + digits[1:])
        body = f"{mant}e{exp_sign}{abs(exp_val)}"
    return sign + body


def _escape_jcs_string(text: str, *, normalize_nfc: bool = False) -> str:
    """RFC 8785 Section 3.2.2.2 UTF-8 JSON string escaping."""
    if normalize_nfc:
        text = unicodedata.normalize("NFC", text)
    out = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_json(value: Any, *, normalize_nfc: bool = False) -> str:
    """Serialize any JSON-compatible value to deterministic RFC 8785 UTF-8 text.

    Args:
        value: Parsed JSON value (dict, list, str, int, float, bool, or None).
        normalize_nfc: Normalize strings to Unicode NFC before serialization
            (enabled by VDR canonical-form v1/v2 evidence snapshots).
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value, normalize_nfc=normalize_nfc)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item, normalize_nfc=normalize_nfc) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for raw_key, item_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(f"JSON object keys must be strings, got {type(raw_key).__name__}")
            key_str = unicodedata.normalize("NFC", raw_key) if normalize_nfc else raw_key
            items.append((key_str, item_val))
        items.sort(key=lambda kv: _utf16_sort_key(kv[0]))
        rendered = [
            f"{_escape_jcs_string(k, normalize_nfc=False)}:{canonical_json(v, normalize_nfc=normalize_nfc)}"
            for k, v in items
        ]
        return "{" + ",".join(rendered) + "}"
    raise TypeError(f"Unsupported JSON value of type {type(value).__name__}")


def canonical_json_bytes(value: Any, *, normalize_nfc: bool = False) -> bytes:
    """Return UTF-8 encoded RFC 8785 canonical JSON bytes with no trailing newline."""
    return canonical_json(value, normalize_nfc=normalize_nfc).encode("utf-8")


def canonical_sha256(value: Any, *, normalize_nfc: bool = False, prefix: bool = False) -> str:
    """Compute lowercase SHA-256 hex digest over RFC 8785 canonical JSON bytes.

    Reproduces `jq -cS . artifact.json | tr -d '\\n' | sha256sum` and WebCrypto
    `crypto.subtle.digest('SHA-256', ...)` on https://vciy.com/verify.
    """
    if isinstance(value, (bytes, bytearray)):
        parsed = json.loads(value.decode("utf-8"))
    elif isinstance(value, str):
        parsed = json.loads(value)
    else:
        parsed = value
    digest = hashlib.sha256(canonical_json_bytes(parsed, normalize_nfc=normalize_nfc)).hexdigest()
    return f"sha256:{digest}" if prefix else digest
