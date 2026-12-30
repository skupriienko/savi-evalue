"""Tier-1 Unit tests for contracts, Ville SAVI, confounding E-values, TOST, and reports."""

from __future__ import annotations

from fractions import Fraction

import pytest

from savi_evalue.confound_bound import evaluate_confounding, vanderweele_evalue_floor
from savi_evalue.contracts import (
    CausalRiskRatio,
    SaviBettingEValue,
    VanderWeeleCausalEValue,
    format_rational,
    invariant_contract,
    parse_rational,
    rule_contract,
    sanitize_text_fail_closed,
)
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.report import (
    render_ascii_report,
    render_html_certificate,
    render_svg_certificate,
)
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale, seal_bet_tape


def test_contract_decorators_attach_metadata() -> None:
    @rule_contract(fdr_method="e_bh_arbitrary_dependence", min_klein_tripwires=3)
    @invariant_contract("forall t: E_t >= 0", alpha="1/20", arithmetic="exact_rational")
    def sample_gate(x: str) -> str:
        return x

    assert sample_gate("ok") == "ok"
    assert sample_gate._rule_contract["fdr_method"] == "e_bh_arbitrary_dependence"  # type: ignore[attr-defined]
    invs = sample_gate._invariant_contracts  # type: ignore[attr-defined]
    assert "forall t: E_t >= 0" in invs
    assert {"alpha": "1/20", "arithmetic": "exact_rational"} in invs


def test_parse_rational_exact_and_rejects_float_or_bool() -> None:
    assert parse_rational("0.05") == Fraction(1, 20)
    assert parse_rational("-1.25") == Fraction(-5, 4)
    assert parse_rational("15/3") == Fraction(5, 1)
    assert parse_rational(7) == Fraction(7, 1)
    assert format_rational(parse_rational("20")) == "20/1"

    with pytest.raises(ValueError, match="IEEE754_FLOAT_REJECTED"):
        parse_rational(0.05)
    with pytest.raises(ValueError, match="IEEE754_FLOAT_REJECTED"):
        parse_rational(True)


def test_sanitize_rejects_bidi_and_nul() -> None:
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        sanitize_text_fail_closed("alpha\u202ebeta")
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        sanitize_text_fail_closed("alpha\x00beta")


def test_typed_wrappers_serialize_cleanly() -> None:
    savi = SaviBettingEValue("25/1")
    assert savi.to_dict() == {"kind": "savi_betting_wealth", "value": "25/1"}

    rr = CausalRiskRatio("5/2", "9/5", "4/1")
    assert rr.to_dict()["kind"] == "causal_risk_ratio"

    vw = VanderWeeleCausalEValue("4/1", "3/1")
    assert vw.to_dict()["kind"] == "vanderweele_causal_evalue"


def test_ville_martingale_white_and_shortfall_black() -> None:
    tape_sha = seal_bet_tape(["1/2", "1/2"])
    steps_short = [
        {"bet_fraction": "1/2", "outcome": "1/1"},
        {"bet_fraction": "1/2", "outcome": "1/1"},
    ]
    res_black = monitor_martingale(steps_short, alpha="1/20", committed_bets_sha256=tape_sha)
    assert res_black["verdict"] == "BLACK"
    assert res_black["reason_code"] == "BLACK_WEALTH_SHORTFALL"
    # Each step multiplies wealth by 1 + (1/2)*(1 - 1/2) = 5/4 -> (5/4)^2 = 25/16.
    # Shortfall from 20/1 is 20 - 25/16 = 295/16.
    assert res_black["final_wealth"]["value"] == "25/16"
    assert res_black["wealth_shortfall"] == "295/16"

    res_white = monitor_martingale(
        [{"e_value": "5/1"}, {"e_value": "4/1"}],
        alpha="1/20",
    )
    assert res_white["verdict"] == "WHITE"
    assert res_white["reason_code"] == "WHITE_ANYTIME_VALID_REJECT"
    assert res_white["wealth_shortfall"] == "0/1"
    assert res_white["first_crossing_step"] == 2


def test_ville_causal_prefix_auto_predictable_schedule() -> None:
    steps = [{"outcome": "1/1", "schedule": "causal_prefix"} for _ in range(30)]
    r_rust = monitor_martingale(steps, alpha="1/20", use_rust=True)
    r_py = monitor_martingale(steps, alpha="1/20", use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"


def test_ebh_fdr_discoveries_and_shortfall() -> None:
    # K = 4, alpha = 1/20 => thresholds for k=1,2,3,4 are 80, 40, 80/3, 20.
    # Sorted e-values: 50 (idx 2), 42 (idx 0), 3 (idx 1), 1 (idx 3).
    # k=1: 50 < 80; k=2: 42 >= 40 -> k* = 2 rejects indices [0, 2]!
    res = ebh_fdr(["42/1", "3/1", "50/1", "1/1"], alpha="1/20")
    assert res["verdict"] == "WHITE"
    assert res["rejected_count"] == 2
    assert res["rejected_indices"] == [0, 2]
    assert res["effective_threshold"] == "40/1"

    res_none = ebh_fdr(["10/1", "5/1"], alpha="1/20")
    assert res_none["verdict"] == "BLACK"
    assert res_none["reason_code"] == "BLACK_NO_EBH_DISCOVERIES"
    # K=2, alpha=1/20 => top threshold 40/1, top e-value 10/1 => shortfall 30/1.
    assert res_none["top_shortfall"] == "30/1"


def test_confound_bound_exact_square_and_missing_mechanism() -> None:
    # RR = 9/5 => 9/5 + sqrt(9/5 * 4/5) = 9/5 + 6/5 = 3/1 exact!
    e_floor, e_ceil, cert = vanderweele_evalue_floor("9/5")
    assert e_floor == Fraction(3, 1)
    assert e_ceil == Fraction(3, 1)
    assert cert["exact_square"] is True

    # Strong E-value (3/1 >= 2/1) but missing mechanism edges -> BLACK_BROKEN_MECHANISM
    res_no_mech = evaluate_confounding(
        CausalRiskRatio("5/2", "9/5", "4/1"),
        c_max="2/1",
        exposure="X",
        outcome="Y",
        mechanism_edges=[],
    )
    assert res_no_mech["verdict"] == "BLACK"
    assert res_no_mech["reason_code"] == "BLACK_BROKEN_MECHANISM"
    assert res_no_mech["broken_mechanism_witness"]["kind"] == "MISSING_MECHANISTIC_PATHWAY"


def test_confound_bound_detects_cycle_and_collider() -> None:
    res_cycle = evaluate_confounding(
        CausalRiskRatio("5/2", "9/5", "4/1"),
        c_max="2/1",
        exposure="X",
        outcome="Y",
        mechanism_edges=[("X", "M"), ("M", "X"), ("M", "Y")],
    )
    assert res_cycle["verdict"] == "BLACK"
    assert res_cycle["broken_mechanism_witness"]["kind"] == "CYCLIC_MECHANISM_DAG"

    res_collider = evaluate_confounding(
        CausalRiskRatio("5/2", "9/5", "4/1"),
        c_max="2/1",
        exposure="X",
        outcome="Y",
        mechanism_edges=[("X", "M"), ("M", "Y"), ("X", "C"), ("U", "C")],
        conditioned_nodes=["C"],
    )
    assert res_collider["verdict"] == "BLACK"
    assert res_collider["broken_mechanism_witness"]["kind"] == "COLLIDER_CONDITIONING"
    assert res_collider["broken_mechanism_witness"]["violating_colliders"] == ["C"]


def test_tost_nhst_fallacy_and_effect_different() -> None:
    sealed = seal_contract(
        contract_id="c-tost",
        observable_metric="drift",
        falsifier_predicate="abs(drift) >= 1/100 or err >= 5/100",
        sesoi_delta="1/100",
        tripwires=[{"direction": "upper", "id": "K1", "metric": "err", "trip_bound": "5/100"}],
    )["contract"]

    # Wide underpowered CI [-2/100, +2/100] with p = 0.42 (> 0.05) -> NHST fallacy blocked!
    under = verify_tost_tripwire(
        sealed,
        ci_low="-2/100",
        ci_high="2/100",
        nhst_p_value="42/100",
    )
    assert under["verdict"] == "BLACK"
    assert under["reason_code"] == "BLACK_UNDERPOWERED_INCONCLUSIVE"
    assert under["nhst_fallacy_blocked"] is True

    # Entire CI above +Delta [2/100, 4/100] -> BLACK_EFFECT_DIFFERENT (4/100 reduces to 1/25)
    diff = verify_tost_tripwire(sealed, ci_low="2/100", ci_high="4/100")
    assert diff["verdict"] == "BLACK"
    assert diff["reason_code"] == "BLACK_EFFECT_DIFFERENT"
    assert diff["unruled_out_effect_witness"] == "1/25"


def test_monochrome_reports_strictly_black_and_white() -> None:
    sample = monitor_martingale([{"e_value": "25/1"}], alpha="1/20")
    ascii_out = render_ascii_report(sample)
    svg_out = render_svg_certificate(sample)
    html_out = render_html_certificate(sample)

    assert "WHITE" in ascii_out
    assert "<svg" in svg_out and "</svg>" in svg_out
    assert "<!DOCTYPE html>" in html_out

    # Extract all hex colors from SVG and HTML: ONLY #000000 and #FFFFFF allowed.
    import re

    colors = set(re.findall(r"#[0-9A-Fa-f]{6}", svg_out + html_out))
    assert colors <= {"#000000", "#FFFFFF"}
