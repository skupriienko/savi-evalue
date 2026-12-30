"""BLUE-2: Popperian Stage-1 SHA-256 TOST equivalence & Gary Klein absorbing Schmitt tripwires."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from fractions import Fraction
from typing import Any

from savi_evalue.contracts import (
    RationalInput,
    canonical_json,
    constant_time_hex_eq,
    format_rational,
    parse_rational,
    sanitize_text_fail_closed,
    sha256_text,
    with_receipt,
)
from savi_evalue.rust_bridge import call_rust_worker

_VACUOUS_FALSIFIERS = frozenset(
    {"none", "never", "false", "true", "n/a", "unfalsifiable", "always true"}
)


def _is_vacuous_falsifier(text: str) -> bool:
    low = text.strip().lower()
    return len(low) < 4 or low in _VACUOUS_FALSIFIERS


def _normalize_tripwire(raw: Mapping[str, Any], seen_ids: set[str]) -> dict[str, str]:
    tw_id = sanitize_text_fail_closed(str(raw.get("id", "")), label="tripwire.id").strip()
    metric = sanitize_text_fail_closed(str(raw.get("metric", "")), label="tripwire.metric").strip()
    direction = sanitize_text_fail_closed(
        str(raw.get("direction", "upper")), label="tripwire.direction"
    ).strip()
    if not tw_id or not metric or tw_id in seen_ids:
        raise ValueError("INVALID_OR_DUPLICATE_TRIPWIRE_ID")
    seen_ids.add(tw_id)
    if direction not in {"upper", "lower"}:
        raise ValueError("INVALID_TRIPWIRE_DIRECTION")
    trip_b = parse_rational(raw["trip_bound"], label="trip_bound")
    reset_b = (
        parse_rational(raw["reset_bound"], label="reset_bound")
        if raw.get("reset_bound") is not None
        else trip_b
    )
    if direction == "upper" and reset_b > trip_b:
        raise ValueError("INVALID_UPPER_SCHMITT_HYSTERESIS")
    if direction == "lower" and reset_b < trip_b:
        raise ValueError("INVALID_LOWER_SCHMITT_HYSTERESIS")
    return {
        "direction": direction,
        "id": tw_id,
        "metric": metric,
        "reset_bound": format_rational(reset_b),
        "trip_bound": format_rational(trip_b),
    }


def _normalize_contract_core(
    src: Mapping[str, Any],
    *,
    min_tripwires: int,
) -> dict[str, Any]:
    cid = sanitize_text_fail_closed(str(src.get("contract_id", "")), label="contract_id").strip()
    obs_metric = sanitize_text_fail_closed(
        str(src.get("observable_metric", "")), label="observable_metric"
    ).strip()
    falsifier = sanitize_text_fail_closed(
        str(src.get("falsifier_predicate", "")), label="falsifier_predicate"
    ).strip()
    if not cid or not obs_metric:
        raise ValueError("MISSING_CONTRACT_IDENTITY_OR_METRIC")
    if _is_vacuous_falsifier(falsifier):
        raise ValueError("VACUOUS_POPPER_FALSIFIER")
    delta = parse_rational(src["sesoi_delta"], label="sesoi_delta")
    if delta <= 0:
        raise ValueError("SESOI_DELTA_MUST_BE_POSITIVE")
    tw_raw = src.get("tripwires")
    if not isinstance(tw_raw, Sequence) or isinstance(tw_raw, str | bytes):
        raise ValueError("MISSING_TRIPWIRES_ARRAY")
    if len(tw_raw) < max(1, min_tripwires):
        raise ValueError("INSUFFICIENT_KLEIN_TRIPWIRES")
    seen_ids: set[str] = set()
    tripwires = [_normalize_tripwire(item, seen_ids) for item in tw_raw]
    return {
        "contract_id": cid,
        "falsifier_predicate": falsifier,
        "observable_metric": obs_metric,
        "sesoi_delta": format_rational(delta),
        "tripwires": tripwires,
    }


def seal_contract(
    contract: Mapping[str, Any] | None = None,
    *,
    contract_id: str = "",
    observable_metric: str = "",
    falsifier_predicate: str = "",
    sesoi_delta: RationalInput = "1/100",
    tripwires: Sequence[Mapping[str, Any]] = (),
    min_tripwires: int = 1,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Seal a pre-data Popperian TOST + Gary Klein pre-mortem contract with canonical SHA-256."""
    raw_src: Mapping[str, Any] = (
        contract
        if contract is not None
        else {
            "contract_id": contract_id,
            "falsifier_predicate": falsifier_predicate,
            "observable_metric": observable_metric,
            "sesoi_delta": sesoi_delta,
            "tripwires": list(tripwires),
        }
    )
    core = _normalize_contract_core(raw_src, min_tripwires=min_tripwires)
    if use_rust:
        rust_res = call_rust_worker(
            {"cmd": "seal_contract", "contract": core, "min_tripwires": max(1, min_tripwires)}
        )
        if rust_res is not None:
            return rust_res

    seal = sha256_text(canonical_json(core))
    sealed_contract = {**core, "seal_sha256": seal}
    return with_receipt({"contract": sealed_contract, "ok": True, "seal_sha256": seal})


def _normalize_observations(
    observations: Sequence[Mapping[str, Any]] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    if isinstance(observations, Mapping):
        raw_list: Sequence[Mapping[str, Any]] = [{"metrics": dict(observations), "tick": 1}]
    else:
        raw_list = observations
    norm: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_list, start=1):
        if not isinstance(item, Mapping):
            raise ValueError("INVALID_OBSERVATION_OBJECT")
        if "metrics" in item and isinstance(item["metrics"], Mapping):
            tick = int(item.get("tick", idx))
            raw_metrics = item["metrics"]
        else:
            tick = idx
            raw_metrics = item
        metrics: dict[str, str] = {}
        for k, v in raw_metrics.items():
            if k == "tick":
                continue
            key_s = sanitize_text_fail_closed(str(k), label="metric_name").strip()
            metrics[key_s] = format_rational(parse_rational(v, label=f"metric:{key_s}"))
        norm.append({"metrics": metrics, "tick": tick})
    return norm


def _step_one_schmitt_py(
    tw: dict[str, Any],
    val: Fraction,
    tick: int,
    latched: bool,
    breaching: dict[str, Any] | None,
    warn_active: dict[str, bool],
) -> tuple[bool, dict[str, Any] | None]:
    trip_b = parse_rational(tw["trip_bound"])
    reset_b = parse_rational(tw["reset_bound"])
    direction = str(tw["direction"])
    tw_id = str(tw["id"])
    tripped = (val >= trip_b) if direction == "upper" else (val <= trip_b)
    in_warn = (val >= reset_b) if direction == "upper" else (val <= reset_b)
    if not tripped:
        warn_active[tw_id] = in_warn
        return latched, breaching
    warn_active[tw_id] = True
    if breaching is None:
        breaching = {
            "direction": direction,
            "metric": str(tw["metric"]),
            "observed_value": format_rational(val),
            "tick": tick,
            "trip_bound": format_rational(trip_b),
            "tripwire_id": tw_id,
        }
    return True, breaching


def _eval_schmitt_stream_py(
    core: dict[str, Any],
    norm_obs: list[dict[str, Any]],
    prior_latched: bool,
) -> tuple[bool, dict[str, Any] | None, list[str]]:
    latched = prior_latched
    breaching: dict[str, Any] | None = (
        {
            "direction": "prior_latch",
            "metric": str(core["observable_metric"]),
            "observed_value": "0/1",
            "tick": 0,
            "trip_bound": "0/1",
            "tripwire_id": "PRIOR_EPOCH_LATCH",
        }
        if prior_latched
        else None
    )
    warn_active: dict[str, bool] = {str(tw["id"]): False for tw in core["tripwires"]}
    for obs in norm_obs:
        tick = int(obs["tick"])
        metrics: dict[str, str] = obs["metrics"]
        for tw in core["tripwires"]:
            m_name = str(tw["metric"])
            if m_name in metrics:
                val = parse_rational(metrics[m_name])
                latched, breaching = _step_one_schmitt_py(
                    tw, val, tick, latched, breaching, warn_active
                )
    warn_ids = sorted(tw_id for tw_id, active in warn_active.items() if active)
    return latched, breaching, warn_ids


def _tamper_response_dict(
    core: dict[str, Any],
    claimed_seal: str,
    computed_seal: str,
    expected_seal: str | None,
) -> dict[str, Any]:
    return with_receipt(
        {
            "breaching_tripwire": None,
            "contract_id": core["contract_id"],
            "latched": True,
            "nhst_fallacy_blocked": False,
            "ok": True,
            "reason_code": "BLACK_POST_HOC_TAMPER",
            "schmitt_warning_ids": [],
            "seal_valid": False,
            "sesoi_delta": core["sesoi_delta"],
            "tamper_witness": {
                "claimed_seal_sha256": claimed_seal,
                "computed_seal_sha256": computed_seal,
                "expected_seal_sha256": expected_seal if expected_seal else None,
            },
            "tost_equivalent": False,
            "unruled_out_effect_witness": None,
            "verdict": "BLACK",
        }
    )


def _select_unruled_witness(low_f: Fraction, high_f: Fraction, delta: Fraction) -> str:
    if high_f >= delta and low_f <= -delta:
        return format_rational(high_f if high_f >= -low_f else low_f)
    return format_rational(high_f if high_f >= delta else low_f)


def _resolve_tost_verdict(
    latched: bool, tost_eq: bool, entirely_outside: bool
) -> tuple[str, str]:
    if latched:
        return "BLACK", "BLACK_TRIPWIRE_HALT"
    if not tost_eq:
        code = "BLACK_EFFECT_DIFFERENT" if entirely_outside else "BLACK_UNDERPOWERED_INCONCLUSIVE"
        return "BLACK", code
    return "WHITE", "WHITE_TOST_EQUIVALENT"


def _verify_tost_python(
    core: dict[str, Any],
    claimed_seal: str,
    expected_seal: str | None,
    low_f: Fraction,
    high_f: Fraction,
    norm_obs: list[dict[str, Any]],
    prior_latched: bool,
    nhst_f: Fraction | None,
) -> dict[str, Any]:
    computed_seal = sha256_text(canonical_json(core))
    seal_ok = (
        bool(claimed_seal)
        and constant_time_hex_eq(claimed_seal, computed_seal)
        and (not expected_seal or constant_time_hex_eq(expected_seal, computed_seal))
    )
    if not seal_ok:
        return _tamper_response_dict(core, claimed_seal, computed_seal, expected_seal)

    latched, breaching, warn_ids = _eval_schmitt_stream_py(core, norm_obs, prior_latched)
    delta = parse_rational(core["sesoi_delta"])
    tost_eq = (-delta < low_f) and (high_f < delta)
    entirely_outside = (low_f >= delta) or (high_f <= -delta)
    unruled = None if tost_eq else _select_unruled_witness(low_f, high_f, delta)
    nhst_blocked = (not tost_eq) and (nhst_f is not None) and (nhst_f > Fraction(1, 20))
    verdict, reason = _resolve_tost_verdict(latched, tost_eq, entirely_outside)

    return with_receipt(
        {
            "breaching_tripwire": breaching,
            "contract_id": core["contract_id"],
            "latched": latched,
            "nhst_fallacy_blocked": nhst_blocked,
            "ok": True,
            "reason_code": reason,
            "schmitt_warning_ids": warn_ids,
            "seal_valid": True,
            "sesoi_delta": format_rational(delta),
            "tamper_witness": None,
            "tost_equivalent": tost_eq,
            "unruled_out_effect_witness": unruled,
            "verdict": verdict,
        }
    )


def verify_tost_tripwire(
    contract: Mapping[str, Any],
    *,
    ci_low: RationalInput,
    ci_high: RationalInput,
    observations: Sequence[Mapping[str, Any]] | Mapping[str, Any] = (),
    expected_seal_sha256: str | None = None,
    prior_latched: bool = False,
    nhst_p_value: RationalInput | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Verify Stage-1 SHA-256 contract seal, absorbing Schmitt tripwires, and strict TOST bounds."""
    core = _normalize_contract_core(contract, min_tripwires=1)
    claimed_seal = sanitize_text_fail_closed(
        str(contract.get("seal_sha256", "")), label="seal_sha256"
    ).strip()
    exp_seal = (
        sanitize_text_fail_closed(expected_seal_sha256, label="expected_seal_sha256").strip()
        if expected_seal_sha256
        else None
    )
    low_f = parse_rational(ci_low, label="ci_low")
    high_f = parse_rational(ci_high, label="ci_high")
    if low_f > high_f:
        raise ValueError("INVALID_CI_ORDERING")
    nhst_f = (
        parse_rational(nhst_p_value, label="nhst_p_value") if nhst_p_value is not None else None
    )
    norm_obs = _normalize_observations(observations)

    if use_rust:
        rust_res = call_rust_worker(
            {
                "ci_high": format_rational(high_f),
                "ci_low": format_rational(low_f),
                "cmd": "verify_tost_tripwire",
                "contract": {**core, "seal_sha256": claimed_seal},
                "expected_seal_sha256": exp_seal,
                "nhst_p_value": format_rational(nhst_f) if nhst_f is not None else None,
                "observations": norm_obs,
                "prior_latched": prior_latched,
            }
        )
        if rust_res is not None:
            return rust_res

    return _verify_tost_python(
        core, claimed_seal, exp_seal, low_f, high_f, norm_obs, prior_latched, nhst_f
    )
