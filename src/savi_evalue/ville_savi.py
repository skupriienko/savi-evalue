"""GREEN Anchor: Exact-rational Ville supermartingale monitor and Wang-Ramdas e-BH controller."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from fractions import Fraction
from typing import Any

from savi_evalue.contracts import (
    MAX_STREAM_STEPS,
    RationalInput,
    SaviBettingEValue,
    add_trunc_dyadic,
    canonical_json,
    constant_time_hex_eq,
    ensure_savi_domain,
    format_rational,
    mul_nonneg_floor_conserved,
    parse_rational,
    sha256_text,
    trunc_toward_zero_dyadic,
    with_receipt,
)
from savi_evalue.rust_bridge import call_rust_worker


def seal_bet_tape(bets: Sequence[RationalInput]) -> str:
    """Compute canonical SHA-256 commitment over a predictable pre-data betting tape."""
    normalized = [format_rational(parse_rational(b, label="bet_tape")) for b in bets]
    return sha256_text(canonical_json(normalized))


def compute_causal_predictable_bet(
    prior_count: int,
    cum_dev: Fraction,
    support_min: Fraction,
    support_max: Fraction,
    null_mean: Fraction,
) -> Fraction:
    """Compute predictable F_{t-1} damped plug-in betting fraction strictly from prior outcomes."""
    if prior_count == 0 or cum_dev == 0:
        return Fraction(0, 1)
    width = support_max - support_min
    step1 = trunc_toward_zero_dyadic(cum_dev / Fraction(prior_count, 1), 24)
    delta_bar = trunc_toward_zero_dyadic(step1 / width, 24)
    gap = (null_mean - support_min) if cum_dev > 0 else (support_max - null_mean)
    raw = delta_bar / (Fraction(2, 1) * gap)
    return trunc_toward_zero_dyadic(raw, 24)


def _is_step_hindsight_flagged(step: Mapping[str, Any]) -> bool:
    if bool(step.get("hindsight_flagged", False)):
        return True
    if bool(step.get("depends_on_current_outcome", False)):
        return True
    if step.get("bet_committed_before_outcome") is False:
        return True
    bet_seq = step.get("bet_seq")
    out_seq = step.get("outcome_seq")
    return isinstance(bet_seq, int) and isinstance(out_seq, int) and bet_seq >= out_seq


def _normalize_step(step: Mapping[str, Any]) -> dict[str, Any]:
    ensure_savi_domain(step)
    hindsight = _is_step_hindsight_flagged(step)
    mode = str(step.get("mode", "efactor" if "e_value" in step else "bet"))
    if mode == "efactor":
        ev_raw = step["e_value"]
        ensure_savi_domain(ev_raw)
        ev = ev_raw.value if isinstance(ev_raw, SaviBettingEValue) else parse_rational(ev_raw)
        null_exp = (
            parse_rational(step["null_expectation_upper"], label="null_expectation_upper")
            if step.get("null_expectation_upper") is not None
            else Fraction(1, 1)
        )
        return {
            "e_value": format_rational(ev),
            "hindsight_flagged": hindsight,
            "mode": "efactor",
            "null_expectation_upper": format_rational(null_exp),
        }
    schedule = str(step.get("schedule", "explicit"))
    bet_raw = step.get("bet_fraction")
    if bet_raw is None and schedule != "causal_prefix":
        raise ValueError("MISSING_OR_INVALID_RATIONAL: bet_fraction")
    bet_str = None if bet_raw is None else format_rational(parse_rational(bet_raw, label="bet"))
    out_val = parse_rational(step["outcome"], label="outcome")
    return {
        "bet_fraction": bet_str,
        "hindsight_flagged": hindsight,
        "mode": "bet",
        "outcome": format_rational(out_val),
        "schedule": schedule,
    }


def _extract_declared_tape(
    norm_steps: list[dict[str, Any]],
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
) -> list[str]:
    tape: list[str] = []
    cum_dev = Fraction(0, 1)
    prior_count = 0
    for st in norm_steps:
        if st["mode"] == "efactor":
            tape.append(str(st["e_value"]))
            continue
        if st["bet_fraction"] is None and st["schedule"] == "causal_prefix":
            lam = compute_causal_predictable_bet(prior_count, cum_dev, s_min, s_max, mu_0)
        else:
            lam = parse_rational(st["bet_fraction"], label="bet_fraction")
        tape.append(format_rational(lam))
        if st["schedule"] == "causal_prefix":
            outcome = parse_rational(st["outcome"], label="outcome")
            cum_dev = add_trunc_dyadic(cum_dev, outcome - mu_0, 24)
            prior_count += 1
    return tape


def _build_martingale_dict(
    *,
    alpha: Fraction,
    threshold: Fraction,
    wealth: Fraction,
    max_wealth: Fraction,
    first_crossing: int | None,
    floor_compressed: bool,
    steps_evaluated: int,
    actual_bets_sha256: str,
    verdict: str,
    reason_code: str,
    shortfall: Fraction,
    witness: dict[str, Any] | None,
) -> dict[str, Any]:
    return with_receipt(
        {
            "actual_bets_sha256": actual_bets_sha256,
            "alpha": format_rational(alpha),
            "final_wealth": SaviBettingEValue(wealth).to_dict(),
            "first_crossing_step": first_crossing,
            "floor_compressed": floor_compressed,
            "max_wealth": format_rational(max_wealth),
            "ok": True,
            "reason_code": reason_code,
            "steps_evaluated": steps_evaluated,
            "threshold": format_rational(threshold),
            "verdict": verdict,
            "violation_witness": witness,
            "wealth_shortfall": format_rational(shortfall),
        }
    )


def _resolve_bet_fraction(
    st: dict[str, Any],
    idx: int,
    prior_count: int,
    cum_dev: Fraction,
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
) -> tuple[Fraction | None, dict[str, Any] | None]:
    if st["schedule"] != "causal_prefix":
        return parse_rational(st["bet_fraction"]), None
    lam_hat = compute_causal_predictable_bet(prior_count, cum_dev, s_min, s_max, mu_0)
    if st["bet_fraction"] is None:
        return lam_hat, None
    supplied = parse_rational(st["bet_fraction"])
    if supplied == lam_hat:
        return supplied, None
    return None, {
        "expected_bet": format_rational(lam_hat),
        "kind": "CAUSAL_PREFIX_MISMATCH",
        "observed_bet": format_rational(supplied),
        "step_index": idx,
    }


def _eval_bet_step_py(
    st: dict[str, Any],
    idx: int,
    prior_count: int,
    cum_dev: Fraction,
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
    stopped: bool,
) -> tuple[Fraction | None, Fraction | None, str | None, dict[str, Any] | None]:
    raw_lam, mismatch = _resolve_bet_fraction(
        st, idx, prior_count, cum_dev, s_min, s_max, mu_0
    )
    if mismatch is not None or raw_lam is None:
        return None, None, "BLACK_HINDSIGHT_LEAK", mismatch
    lam = Fraction(0, 1) if stopped else raw_lam
    e_min = Fraction(1, 1) + lam * (s_min - mu_0)
    e_max = Fraction(1, 1) + lam * (s_max - mu_0)
    if e_min < 0 or e_max < 0:
        bad_ep, bad_val = (s_min, e_min) if e_min < 0 else (s_max, e_max)
        witness = {
            "bet_fraction": format_rational(raw_lam),
            "endpoint_factor": format_rational(bad_val),
            "kind": "SUPPORT_BANKRUPTCY_RISK",
            "step_index": idx,
            "violating_endpoint": format_rational(bad_ep),
        }
        return None, None, "BLACK_NEGATIVE_WEALTH_BET", witness
    outcome = parse_rational(st["outcome"])
    if not (s_min <= outcome <= s_max):
        witness = {
            "kind": "OUTCOME_OUTSIDE_SUPPORT",
            "outcome": format_rational(outcome),
            "step_index": idx,
            "support_max": format_rational(s_max),
            "support_min": format_rational(s_min),
        }
        return None, None, "BLACK_DOMAIN_VIOLATION", witness
    return Fraction(1, 1) + lam * (outcome - mu_0), outcome, None, None


def _eval_efactor_step_py(
    st: dict[str, Any],
    idx: int,
    stopped: bool,
) -> tuple[Fraction | None, str | None, dict[str, Any] | None]:
    ev = parse_rational(st["e_value"])
    if ev < 0:
        return (
            None,
            "BLACK_NEGATIVE_WEALTH_BET",
            {"e_value": format_rational(ev), "kind": "NEGATIVE_EVALUE", "step_index": idx},
        )
    null_exp = parse_rational(st["null_expectation_upper"])
    if null_exp > 1:
        return (
            None,
            "BLACK_SUPER_UNIT_NULL_EXPECTATION",
            {
                "kind": "NULL_EXPECTATION_GT_ONE",
                "null_expectation_upper": format_rational(null_exp),
                "step_index": idx,
            },
        )
    return (Fraction(1, 1) if stopped else ev), None, None


def _step_factor_or_error(
    st: dict[str, Any],
    idx: int,
    prior_count: int,
    cum_dev: Fraction,
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
    stopped: bool,
) -> tuple[Fraction | None, int, Fraction, str | None, dict[str, Any] | None]:
    if st["hindsight_flagged"]:
        return (
            None,
            prior_count,
            cum_dev,
            "BLACK_HINDSIGHT_LEAK",
            {"kind": "NON_PREDICTABLE_BET", "step_index": idx},
        )
    if st["mode"] == "efactor":
        ef, err, wit = _eval_efactor_step_py(st, idx, stopped)
        return ef, prior_count, cum_dev, err, wit
    ef, outcome, err, wit = _eval_bet_step_py(
        st, idx, prior_count, cum_dev, s_min, s_max, mu_0, stopped
    )
    if outcome is not None and st["schedule"] == "causal_prefix":
        cum_dev = add_trunc_dyadic(cum_dev, outcome - mu_0, 24)
        prior_count += 1
    return ef, prior_count, cum_dev, err, wit


def _tape_mismatch_dict(
    alpha_f: Fraction, threshold: Fraction, actual_sha: str, committed_sha: str
) -> dict[str, Any]:
    return _build_martingale_dict(
        alpha=alpha_f,
        threshold=threshold,
        wealth=Fraction(1, 1),
        max_wealth=Fraction(1, 1),
        first_crossing=None,
        floor_compressed=False,
        steps_evaluated=0,
        actual_bets_sha256=actual_sha,
        verdict="BLACK",
        reason_code="BLACK_HINDSIGHT_LEAK",
        shortfall=threshold - Fraction(1, 1),
        witness={
            "actual_bets_sha256": actual_sha,
            "committed_bets_sha256": committed_sha,
            "kind": "BET_TAPE_SHA256_MISMATCH",
        },
    )


def _run_martingale_steps_py(
    norm_steps: list[dict[str, Any]],
    alpha_f: Fraction,
    threshold: Fraction,
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
    stop_on_crossing: bool,
    actual_sha: str,
) -> dict[str, Any]:
    wealth, max_wealth, cum_dev = Fraction(1, 1), Fraction(1, 1), Fraction(0, 1)
    first_crossing: int | None = None
    floor_compressed, prior_count, stopped = False, 0, False
    for idx, st in enumerate(norm_steps, start=1):
        e_factor, prior_count, cum_dev, err_code, witness = _step_factor_or_error(
            st, idx, prior_count, cum_dev, s_min, s_max, mu_0, stopped
        )
        if err_code is not None or e_factor is None:
            sf = (threshold - wealth) if wealth < threshold else Fraction(0, 1)
            return _build_martingale_dict(
                alpha=alpha_f,
                threshold=threshold,
                wealth=wealth,
                max_wealth=max_wealth,
                first_crossing=first_crossing,
                floor_compressed=floor_compressed,
                steps_evaluated=idx - 1,
                actual_bets_sha256=actual_sha,
                verdict="BLACK",
                reason_code=err_code or "BLACK_INVALID_STEP",
                shortfall=sf,
                witness=witness,
            )
        wealth, comp = mul_nonneg_floor_conserved(wealth, e_factor)
        floor_compressed = floor_compressed or comp
        max_wealth = max(max_wealth, wealth)
        if first_crossing is None and wealth >= threshold:
            first_crossing = idx
            stopped = stop_on_crossing
    return _finalize_martingale_dict(
        alpha_f,
        threshold,
        wealth,
        max_wealth,
        first_crossing,
        floor_compressed,
        len(norm_steps),
        actual_sha,
    )


def _finalize_martingale_dict(
    alpha_f: Fraction,
    threshold: Fraction,
    wealth: Fraction,
    max_wealth: Fraction,
    first_crossing: int | None,
    floor_compressed: bool,
    total_steps: int,
    actual_sha: str,
) -> dict[str, Any]:
    hit = wealth >= threshold
    verdict = "WHITE" if hit else "BLACK"
    reason = "WHITE_ANYTIME_VALID_REJECT" if hit else "BLACK_WEALTH_SHORTFALL"
    shortfall = Fraction(0, 1) if hit else (threshold - wealth)
    return _build_martingale_dict(
        alpha=alpha_f,
        threshold=threshold,
        wealth=wealth,
        max_wealth=max_wealth,
        first_crossing=first_crossing,
        floor_compressed=floor_compressed,
        steps_evaluated=total_steps,
        actual_bets_sha256=actual_sha,
        verdict=verdict,
        reason_code=reason,
        shortfall=shortfall,
        witness=None,
    )


def _monitor_martingale_python(
    norm_steps: list[dict[str, Any]],
    alpha_f: Fraction,
    s_min: Fraction,
    s_max: Fraction,
    mu_0: Fraction,
    stop_on_crossing: bool,
    committed_bets_sha256: str | None,
) -> dict[str, Any]:
    threshold = Fraction(1, 1) / alpha_f
    actual_sha = sha256_text(
        canonical_json(_extract_declared_tape(norm_steps, s_min, s_max, mu_0))
    )
    if committed_bets_sha256 and not constant_time_hex_eq(committed_bets_sha256, actual_sha):
        return _tape_mismatch_dict(alpha_f, threshold, actual_sha, committed_bets_sha256)
    return _run_martingale_steps_py(
        norm_steps, alpha_f, threshold, s_min, s_max, mu_0, stop_on_crossing, actual_sha
    )


def monitor_martingale(
    steps: Sequence[Mapping[str, Any]],
    *,
    alpha: RationalInput = "1/20",
    support_min: RationalInput = "0/1",
    support_max: RationalInput = "1/1",
    null_mean: RationalInput = "1/2",
    stop_on_crossing: bool = False,
    committed_bets_sha256: str | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Run exact-rational Ville supermartingale monitor with predictable filtration guards."""
    ensure_savi_domain(steps)
    if len(steps) > MAX_STREAM_STEPS:
        raise ValueError("STREAM_STEP_LIMIT_EXCEEDED")
    alpha_f = parse_rational(alpha, label="alpha")
    if not (0 < alpha_f < 1):
        raise ValueError("INVALID_ALPHA_RANGE")
    s_min = parse_rational(support_min, label="support_min")
    s_max = parse_rational(support_max, label="support_max")
    mu_0 = parse_rational(null_mean, label="null_mean")
    if not (s_min < mu_0 < s_max):
        raise ValueError("INVALID_SUPPORT_OR_NULL_MEAN")

    norm_steps = [_normalize_step(st) for st in steps]
    if use_rust:
        rust_res = call_rust_worker(
            {
                "alpha": format_rational(alpha_f),
                "cmd": "step_martingale",
                "committed_bets_sha256": committed_bets_sha256,
                "null_mean": format_rational(mu_0),
                "steps": norm_steps,
                "stop_on_crossing": stop_on_crossing,
                "support_max": format_rational(s_max),
                "support_min": format_rational(s_min),
            }
        )
        if rust_res is not None:
            return rust_res

    return _monitor_martingale_python(
        norm_steps, alpha_f, s_min, s_max, mu_0, stop_on_crossing, committed_bets_sha256
    )


def _ebh_negative_dict(
    alpha_f: Fraction, k_total: int, idx: int, ev: Fraction
) -> dict[str, Any]:
    req_k1 = Fraction(k_total, 1) / alpha_f
    return with_receipt(
        {
            "alpha": format_rational(alpha_f),
            "arithmetic_mean_emerger": "0/1",
            "effective_threshold": None,
            "hypothesis_count": k_total,
            "ok": True,
            "reason_code": "BLACK_NEGATIVE_EVALUE",
            "rejected_count": 0,
            "rejected_indices": [],
            "top_shortfall": format_rational(req_k1),
            "verdict": "BLACK",
            "violation_witness": {"e_value": format_rational(ev), "index": idx},
        }
    )


def _ebh_fdr_python(e_vals: list[Fraction], alpha_f: Fraction) -> dict[str, Any]:
    k_total = len(e_vals)
    sum_e = Fraction(0, 1)
    for idx, ev in enumerate(e_vals):
        if ev < 0:
            return _ebh_negative_dict(alpha_f, k_total, idx, ev)
        sum_e = add_trunc_dyadic(sum_e, ev, 48)

    arith_mean = sum_e / Fraction(k_total, 1)
    ranked = sorted(enumerate(e_vals), key=lambda pair: (-pair[1], pair[0]))
    k_star = 0
    for rank_zero, (_, ev) in enumerate(ranked):
        k = rank_zero + 1
        if ev >= (Fraction(k_total, k) / alpha_f):
            k_star = k

    if k_star > 0:
        rejected = sorted(idx for idx, _ in ranked[:k_star])
        eff_thresh = Fraction(k_total, k_star) / alpha_f
        verdict, reason, shortfall = "WHITE", "WHITE_EBH_DISCOVERIES", Fraction(0, 1)
    else:
        rejected = []
        eff_thresh = Fraction(k_total, 1) / alpha_f
        verdict, reason, shortfall = "BLACK", "BLACK_NO_EBH_DISCOVERIES", eff_thresh - ranked[0][1]

    return with_receipt(
        {
            "alpha": format_rational(alpha_f),
            "arithmetic_mean_emerger": format_rational(arith_mean),
            "effective_threshold": format_rational(eff_thresh),
            "hypothesis_count": k_total,
            "ok": True,
            "reason_code": reason,
            "rejected_count": k_star,
            "rejected_indices": rejected,
            "top_shortfall": format_rational(shortfall),
            "verdict": verdict,
            "violation_witness": None,
        }
    )


def ebh_fdr(
    e_values: Sequence[RationalInput | SaviBettingEValue | Mapping[str, Any]],
    *,
    alpha: RationalInput = "1/20",
    use_rust: bool = True,
) -> dict[str, Any]:
    """Run Wang-Ramdas exact-rational e-BH FDR control under arbitrary dependence."""
    if not e_values or len(e_values) > MAX_STREAM_STEPS:
        raise ValueError("INVALID_EVALUES_COUNT")
    alpha_f = parse_rational(alpha, label="alpha")
    if not (0 < alpha_f < 1) or alpha_f.denominator > (1 << 40):
        raise ValueError("INVALID_ALPHA_RANGE")

    parsed: list[Fraction] = []
    for item in e_values:
        ensure_savi_domain(item)
        if isinstance(item, SaviBettingEValue):
            parsed.append(item.value)
        elif isinstance(item, Mapping):
            parsed.append(parse_rational(item["value"], label="e_value"))
        else:
            parsed.append(parse_rational(item, label="e_value"))

    if use_rust:
        rust_res = call_rust_worker(
            {
                "alpha": format_rational(alpha_f),
                "cmd": "ebh_fdr",
                "e_values": [format_rational(v) for v in parsed],
            }
        )
        if rust_res is not None:
            return rust_res

    return _ebh_fdr_python(parsed, alpha_f)
