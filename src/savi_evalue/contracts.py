"""Contract decorators, homonym-disjoint typed wrappers, exact rationals, and input guards."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Literal, TypeVar

MAX_STDIN_BYTES = 4_194_304
MAX_WIRE_CHARS = 8_000
MAX_STREAM_STEPS = 100_000
MAX_DAG_NODES = 10_000
MAX_EXACT_INT = (1 << 62) - 1
COMPRESS_BOUND = (1 << 40) - 1
DYADIC_FLOOR_BITS = 36

RationalInput = str | int | Fraction

F = TypeVar("F", bound=Callable[..., Any])

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))
_SAVI_KINDS = frozenset({"savi_betting_wealth", "savi_evalue", "ville_martingale"})
_CAUSAL_KINDS = frozenset({"causal_risk_ratio", "vanderweele_causal_evalue", "causal_evalue"})


class HomonymTypeError(ValueError):
    """Raised when SAVI game-theoretic e-values and VanderWeele causal E-values are mixed."""


def has_bidi_or_nul(text: str) -> bool:
    """Return True if text contains NUL bytes or Unicode BiDi control characters."""
    for ch in text:
        code = ord(ch)
        if code == 0 or any(lo <= code <= hi for lo, hi in _BIDI_RANGES):
            return True
    return False


def sanitize_text_fail_closed(text: str, *, label: str = "input") -> str:
    """Enforce <= 4 MiB UTF-8 payload cap and reject BiDi controls or NUL bytes."""
    if len(text.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} exceeds {MAX_STDIN_BYTES} bytes")
    if has_bidi_or_nul(text):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    return text


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically with sorted keys and ASCII compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def constant_time_hex_eq(lhs: str, rhs: str) -> bool:
    """Compare two ASCII digest strings in constant time."""
    return hmac.compare_digest(lhs.encode("utf-8"), rhs.encode("utf-8"))


def with_receipt(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical SHA-256 receipt_sha256 over all non-receipt fields."""
    clean = {k: v for k, v in payload.items() if k != "receipt_sha256"}
    clean["receipt_sha256"] = sha256_text(canonical_json(clean))
    return clean


def _check_rational_bounds(val: Fraction, *, label: str) -> Fraction:
    if abs(val.numerator) > MAX_EXACT_INT or val.denominator > MAX_EXACT_INT:
        raise ValueError(f"RATIONAL_BOUND_EXCEEDED in {label}")
    return val


def _parse_decimal_str(raw: str, int_part: str, frac_part: str, *, label: str) -> Fraction:
    if not frac_part or not frac_part.isdigit():
        raise ValueError(f"INVALID_DECIMAL in {label}: {raw}")
    if len(frac_part) > 18:
        raise ValueError(f"DECIMAL_PRECISION_EXCEEDED in {label}")
    neg = int_part.startswith("-")
    digits_int = int_part[1:] if int_part.startswith(("-", "+")) else int_part
    if not digits_int or not digits_int.isdigit():
        raise ValueError(f"INVALID_DECIMAL in {label}: {raw}")
    scale = 10 ** len(frac_part)
    combined = int(digits_int) * scale + int(frac_part)
    signed = -combined if neg else combined
    return _check_rational_bounds(Fraction(signed, scale), label=label)


def _parse_slash_rational(text: str, *, label: str) -> Fraction:
    parts = text.split("/")
    if len(parts) != 2:
        raise ValueError(f"INVALID_RATIONAL in {label}: {text}")
    try:
        num = int(parts[0].strip())
        den = int(parts[1].strip())
    except ValueError as exc:
        raise ValueError(f"INVALID_RATIONAL in {label}: {text}") from exc
    if den <= 0:
        raise ValueError(f"NON_POSITIVE_DENOMINATOR in {label}: {text}")
    return _check_rational_bounds(Fraction(num, den), label=label)


def _parse_string_rational(value: str, *, label: str) -> Fraction:
    text = sanitize_text_fail_closed(value, label=label).strip()
    if not text:
        raise ValueError(f"EMPTY_RATIONAL in {label}")
    if "/" in text:
        return _parse_slash_rational(text, label=label)
    if "." in text:
        lhs, rhs = text.split(".", 1)
        return _parse_decimal_str(text, lhs, rhs, label=label)
    try:
        return _check_rational_bounds(Fraction(int(text), 1), label=label)
    except ValueError as exc:
        raise ValueError(f"INVALID_RATIONAL in {label}: {text}") from exc


def parse_rational(value: Any, *, label: str = "rational") -> Fraction:
    """Parse an exact rational from Fraction, int, 'p/q', or decimal string; reject floats."""
    if isinstance(value, bool | float):
        raise ValueError(f"IEEE754_FLOAT_REJECTED in {label}")
    if isinstance(value, Fraction):
        return _check_rational_bounds(value, label=label)
    if isinstance(value, int):
        return _check_rational_bounds(Fraction(value, 1), label=label)
    if isinstance(value, str):
        return _parse_string_rational(value, label=label)
    raise ValueError(f"INVALID_RATIONAL_TYPE in {label}: {type(value).__name__}")


def format_rational(val: Fraction) -> str:
    """Format a reduced Fraction deterministically as 'p/q'."""
    return f"{val.numerator}/{val.denominator}"


def trunc_toward_zero_dyadic(val: Fraction, bits: int) -> Fraction:
    """Truncate denominator toward zero onto 2^bits when val.denominator exceeds 2^bits."""
    cap = 1 << bits
    if val.denominator <= cap:
        return val
    neg = val.numerator < 0
    shifted = (abs(val.numerator) << bits) // val.denominator
    res = Fraction(shifted, cap)
    return -res if neg else res


def add_trunc_dyadic(lhs: Fraction, rhs: Fraction, bits: int) -> Fraction:
    """Add two rationals with exact 1:1 dyadic truncation when components exceed 2^62 - 1."""
    total = lhs + rhs
    if abs(total.numerator) <= MAX_EXACT_INT and total.denominator <= MAX_EXACT_INT:
        return trunc_toward_zero_dyadic(total, bits)
    lt = trunc_toward_zero_dyadic(lhs, bits)
    rt = trunc_toward_zero_dyadic(rhs, bits)
    total2 = lt + rt
    if abs(total2.numerator) <= MAX_EXACT_INT and total2.denominator <= MAX_EXACT_INT:
        return trunc_toward_zero_dyadic(total2, bits)
    return lt


def mul_nonneg_floor_conserved(lhs: Fraction, rhs: Fraction) -> tuple[Fraction, bool]:
    """Multiply two non-negative rationals with conservative floor dyadic compression."""
    if lhs < 0 or rhs < 0:
        raise ValueError("NEGATIVE_FACTOR_IN_CONSERVED_MUL")
    if lhs == 0 or rhs == 0:
        return Fraction(0, 1), False
    p1, q1 = lhs.numerator, lhs.denominator
    p2, q2 = rhs.numerator, rhs.denominator
    g1 = math.gcd(p1, q2)
    g2 = math.gcd(p2, q1)
    num = (p1 // g1) * (p2 // g2)
    den = (q1 // g2) * (q2 // g1)
    if num <= COMPRESS_BOUND and den <= COMPRESS_BOUND:
        return Fraction(num, den), False
    whole = num // den
    if whole >= COMPRESS_BOUND:
        return Fraction(COMPRESS_BOUND, 1), True
    whole_bits = whole.bit_length()
    shift = min(DYADIC_FLOOR_BITS, max(0, 40 - whole_bits))
    c_num = (num << shift) // den
    c_den = 1 << shift
    return Fraction(c_num, c_den), True


@dataclass(frozen=True)
class SaviBettingEValue:
    """Distinct typed wrapper for a game-theoretic SAVI betting e-value / martingale wealth."""

    value: Fraction
    kind: Literal["savi_betting_wealth"] = "savi_betting_wealth"

    def __init__(self, value: RationalInput) -> None:
        parsed = parse_rational(value, label="SaviBettingEValue")
        if parsed < 0:
            raise ValueError("SaviBettingEValue must be non-negative")
        object.__setattr__(self, "value", parsed)
        object.__setattr__(self, "kind", "savi_betting_wealth")

    def to_dict(self) -> dict[str, str]:
        """Serialize with explicit domain tag preventing causal homonym confusion."""
        return {"kind": self.kind, "value": format_rational(self.value)}


@dataclass(frozen=True)
class CausalRiskRatio:
    """Distinct typed wrapper for an observational risk ratio and confidence interval."""

    point_rr: Fraction
    ci_low: Fraction
    ci_high: Fraction
    kind: Literal["causal_risk_ratio"] = "causal_risk_ratio"

    def __init__(
        self,
        point_rr: RationalInput,
        ci_low: RationalInput,
        ci_high: RationalInput,
    ) -> None:
        pt = parse_rational(point_rr, label="point_rr")
        lo = parse_rational(ci_low, label="ci_low")
        hi = parse_rational(ci_high, label="ci_high")
        if lo <= 0 or not (lo <= pt <= hi):
            raise ValueError("INVALID_CI_ORDERING: require 0 < ci_low <= point_rr <= ci_high")
        object.__setattr__(self, "point_rr", pt)
        object.__setattr__(self, "ci_low", lo)
        object.__setattr__(self, "ci_high", hi)
        object.__setattr__(self, "kind", "causal_risk_ratio")

    def to_dict(self) -> dict[str, str]:
        """Serialize with explicit causal risk-ratio tag."""
        return {
            "ci_high": format_rational(self.ci_high),
            "ci_low": format_rational(self.ci_low),
            "kind": self.kind,
            "point_rr": format_rational(self.point_rr),
        }


@dataclass(frozen=True)
class VanderWeeleCausalEValue:
    """Distinct typed wrapper for a certified floor VanderWeele-Ding causal E-value."""

    point_evalue_floor: Fraction
    ci_evalue_floor: Fraction
    kind: Literal["vanderweele_causal_evalue"] = "vanderweele_causal_evalue"

    def __init__(
        self,
        point_evalue_floor: RationalInput,
        ci_evalue_floor: RationalInput,
    ) -> None:
        pt = parse_rational(point_evalue_floor, label="point_evalue_floor")
        ci = parse_rational(ci_evalue_floor, label="ci_evalue_floor")
        if pt < 1 or ci < 1:
            raise ValueError("VanderWeeleCausalEValue must be >= 1/1")
        object.__setattr__(self, "point_evalue_floor", pt)
        object.__setattr__(self, "ci_evalue_floor", ci)
        object.__setattr__(self, "kind", "vanderweele_causal_evalue")

    def to_dict(self) -> dict[str, str]:
        """Serialize with explicit VanderWeele causal sensitivity tag."""
        return {
            "ci_evalue_floor": format_rational(self.ci_evalue_floor),
            "kind": self.kind,
            "point_evalue_floor": format_rational(self.point_evalue_floor),
        }


def ensure_savi_domain(obj: Any) -> None:
    """Reject VanderWeele causal objects or tagged payloads passed into SAVI functions."""
    if isinstance(obj, CausalRiskRatio | VanderWeeleCausalEValue):
        raise HomonymTypeError(
            "HOMONYM_TYPE_ERROR: causal risk ratio or VanderWeele E-value passed to SAVI monitor"
        )
    if isinstance(obj, Mapping):
        kind = str(obj.get("kind", ""))
        if kind in _CAUSAL_KINDS or "point_rr" in obj or "ci_evalue_floor" in obj:
            raise HomonymTypeError(
                "HOMONYM_TYPE_ERROR: causal risk-ratio payload passed to SAVI monitor"
            )


def ensure_causal_domain(obj: Any) -> None:
    """Reject SAVI betting e-value objects or tagged payloads passed into confounding gate."""
    if isinstance(obj, SaviBettingEValue):
        raise HomonymTypeError(
            "HOMONYM_TYPE_ERROR: SAVI betting e-value passed to VanderWeele confounding gate"
        )
    if isinstance(obj, Mapping):
        kind = str(obj.get("kind", ""))
        if (
            kind in _SAVI_KINDS
            or "bet_fraction" in obj
            or "final_wealth" in obj
            or "martingale_wealth" in obj
        ):
            raise HomonymTypeError(
                "HOMONYM_TYPE_ERROR: SAVI betting e-value payload passed to confounding gate"
            )


def rule_contract(*expressions: str, **metadata: Any) -> Callable[[F], F]:
    """Attach declarative scientific governance rule metadata to a Python callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        record: dict[str, Any] = dict(metadata)
        if expressions:
            record["expressions"] = list(expressions)
        wrapper._rule_contract = record  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def invariant_contract(*expressions: str, **metadata: Any) -> Callable[[F], F]:
    """Attach mathematical invariant contract expressions or parameters to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        existing: list[Any] = list(getattr(func, "_invariant_contracts", []))
        for expr in expressions:
            existing.append(expr)
        if metadata:
            existing.append(dict(metadata))
        wrapper._invariant_contracts = existing  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator
