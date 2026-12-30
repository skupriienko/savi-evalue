"""Tier-5 AIAG-VDA FMEA Poka-Yoke tests covering all 9 locked failure modes."""

from __future__ import annotations

import math
from fractions import Fraction

import pytest

from savi_evalue.confound_bound import evaluate_confounding
from savi_evalue.contracts import (
    CausalRiskRatio,
    HomonymTypeError,
    SaviBettingEValue,
    VanderWeeleCausalEValue,
    canonical_json,
)
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale, seal_bet_tape


def test_poka_yoke_fmea_350_01_hindsight_bet_rejected() -> None:
    """FMEA-350-01: Hindsight betting leaks (flag, tape mutation, causal mismatch) fail closed."""
    # Vector A: explicit post-outcome flag / timestamp violation
    steps_flag = [{"bet_committed_before_outcome": False, "bet_fraction": "1/1", "outcome": "1/1"}]
    r1 = monitor_martingale(steps_flag, use_rust=True)
    p1 = monitor_martingale(steps_flag, use_rust=False)
    assert r1 == p1
    assert r1["verdict"] == "BLACK" and r1["reason_code"] == "BLACK_HINDSIGHT_LEAK"

    # Vector B: pre-committed SHA-256 bet tape mutated after peering at X_2
    sealed_tape = seal_bet_tape(["1/2", "1/2"])
    mutated_steps = [
        {"bet_fraction": "1/2", "outcome": "1/1"},
        {"bet_fraction": "3/2", "outcome": "1/1"},
    ]
    r2 = monitor_martingale(mutated_steps, committed_bets_sha256=sealed_tape, use_rust=True)
    p2 = monitor_martingale(mutated_steps, committed_bets_sha256=sealed_tape, use_rust=False)
    assert r2 == p2
    assert r2["verdict"] == "BLACK" and r2["reason_code"] == "BLACK_HINDSIGHT_LEAK"
    assert r2["violation_witness"]["kind"] == "BET_TAPE_SHA256_MISMATCH"

    # Vector C: causal_prefix schedule where step 1 supplies non-zero hindsight bet (expected 0/1)
    causal_tamper = [
        {"bet_fraction": "1/1", "outcome": "1/1", "schedule": "causal_prefix"},
    ]
    r3 = monitor_martingale(causal_tamper, use_rust=True)
    p3 = monitor_martingale(causal_tamper, use_rust=False)
    assert r3 == p3
    assert r3["verdict"] == "BLACK" and r3["reason_code"] == "BLACK_HINDSIGHT_LEAK"
    assert r3["violation_witness"]["kind"] == "CAUSAL_PREFIX_MISMATCH"


def test_poka_yoke_fmea_350_02_long_stream_exact_gcd_and_floor_conservation() -> None:
    """FMEA-350-02: >1,000 steps avoid i128 overflow; GCD cancels and primes floor-conserve."""
    # Part A: 1,200 canceling steps keep exact p/q without compression
    canceling = []
    for i in range(1200):
        canceling.append({"e_value": "21/20" if i % 2 == 0 else "20/21"})
    canceling.append({"e_value": "20/1"})
    rc = monitor_martingale(canceling, alpha="1/20", use_rust=True)
    pc = monitor_martingale(canceling, alpha="1/20", use_rust=False)
    assert canonical_json(rc) == canonical_json(pc)
    assert rc["floor_compressed"] is False
    assert rc["final_wealth"]["value"] == "20/1"
    assert rc["verdict"] == "WHITE"

    # Part B: 1,050 prime-ratio steps surpass 2^62 - 1 and trigger conservative floor conservation
    primes = [101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167]
    prime_steps = []
    exact_prod = Fraction(1, 1)
    for i in range(1050):
        p_num = primes[i % 7]
        p_den = primes[7 + (i % 7)]
        # Wait: p_num < p_den <= 1, so null expectation <= 1 is trivially valid
        factor = Fraction(p_den - 2, p_den) if i % 3 == 0 else Fraction(p_num, p_num)
        if i % 3 == 0:
            factor = Fraction(p_den - 1, p_den)
        else:
            q_odd = primes[(i * 3) % len(primes)]
            factor = Fraction(q_odd - 1, q_odd)
        exact_prod *= factor
        prime_steps.append({"e_value": f"{factor.numerator}/{factor.denominator}"})

    rf = monitor_martingale(prime_steps, alpha="1/20", use_rust=True)
    pf = monitor_martingale(prime_steps, alpha="1/20", use_rust=False)
    assert canonical_json(rf) == canonical_json(pf)
    assert rf["floor_compressed"] is True

    num_s, den_s = rf["final_wealth"]["value"].split("/")
    conserved_wealth = Fraction(int(num_s), int(den_s))
    assert Fraction(0, 1) <= conserved_wealth <= exact_prod


def test_poka_yoke_fmea_350_03_negative_wealth_bet_blocked() -> None:
    """FMEA-350-03: Bet allowing E_t < 0 on support [a, b] is blocked even if realized X_t wins."""
    # On [0, 1] with mu_0 = 1/2, lambda = 3/1 gives 1 + 3*(0 - 1/2) = -1/2 < 0 at endpoint 0/1!
    reckless = [{"bet_fraction": "3/1", "outcome": "1/1"}]
    r = monitor_martingale(reckless, support_min="0/1", support_max="1/1", null_mean="1/2")
    p = monitor_martingale(
        reckless, support_min="0/1", support_max="1/1", null_mean="1/2", use_rust=False
    )
    assert r == p
    assert r["verdict"] == "BLACK"
    assert r["reason_code"] == "BLACK_NEGATIVE_WEALTH_BET"
    assert r["violation_witness"]["violating_endpoint"] == "0/1"
    assert r["violation_witness"]["endpoint_factor"] == "-1/2"


def test_poka_yoke_fmea_351_01_savi_vs_vanderweele_homonym_type_barrier() -> None:
    """FMEA-351-01: Mixing SAVI e-values and VanderWeele E-values raises HOMONYM_TYPE_ERROR."""
    savi_obj = SaviBettingEValue("25/1")
    with pytest.raises(HomonymTypeError, match="HOMONYM_TYPE_ERROR"):
        evaluate_confounding(savi_obj)  # type: ignore[arg-type]

    martingale_res = monitor_martingale([{"e_value": "25/1"}])
    with pytest.raises(HomonymTypeError, match="HOMONYM_TYPE_ERROR"):
        evaluate_confounding(martingale_res["final_wealth"])

    causal_rr = CausalRiskRatio("3/1", "2/1", "4/1")
    causal_ev = VanderWeeleCausalEValue("5/1", "3/1")
    with pytest.raises(HomonymTypeError, match="HOMONYM_TYPE_ERROR"):
        monitor_martingale([causal_rr.to_dict()])
    with pytest.raises(HomonymTypeError, match="HOMONYM_TYPE_ERROR"):
        ebh_fdr([causal_ev])  # type: ignore[list-item]


def test_poka_yoke_fmea_351_02_protective_rr_inversion_and_null_straddle() -> None:
    """FMEA-351-02: Protective RR < 1 checks null straddle and inverts CI upper bound 1/UL."""
    edges = [("X", "M"), ("M", "Y")]

    # Case A: Protective RR = 3/5 with CI [2/5, 6/5] straddles 1.0 -> CI E-value == 1/1 -> BLACK
    r_strad = evaluate_confounding(
        "3/5", ci_low="2/5", ci_high="6/5", c_max="3/2", mechanism_edges=edges, use_rust=True
    )
    p_strad = evaluate_confounding(
        "3/5", ci_low="2/5", ci_high="6/5", c_max="3/2", mechanism_edges=edges, use_rust=False
    )
    assert r_strad == p_strad
    assert r_strad["null_straddled"] is True
    assert r_strad["causal_evalue"]["ci_evalue_floor"] == "1/1"
    assert r_strad["verdict"] == "BLACK"
    assert r_strad["reason_code"] == "BLACK_NULL_STRADDLED_CI"

    # Case B: Protective point RR = 2/5, CI [1/5, 5/9] -> invert UL = 5/9 -> 9/5 => E(9/5) = 3/1.
    # If C_max = 4/1, 3/1 < 4/1 MUST fail (whereas wrongly inverting LL = 1/5 -> 5/1 would pass!).
    r_prot = evaluate_confounding(
        "2/5", ci_low="1/5", ci_high="5/9", c_max="4/1", mechanism_edges=edges, use_rust=True
    )
    p_prot = evaluate_confounding(
        "2/5", ci_low="1/5", ci_high="5/9", c_max="4/1", mechanism_edges=edges, use_rust=False
    )
    assert r_prot == p_prot
    assert r_prot["protective_inverted"] is True
    assert r_prot["normalized_ci_limit"] == "9/5"
    assert r_prot["causal_evalue"]["ci_evalue_floor"] == "3/1"
    assert r_prot["verdict"] == "BLACK"
    assert r_prot["nullifying_confounder"] == {"rr_uy": "3/1", "rr_xu": "3/1"}


def test_poka_yoke_fmea_351_03_isqrt_floor_never_overstates_threshold() -> None:
    """FMEA-351-03: Borderline RR just under 9/5 (where E(9/5) == 3) never rounds up to WHITE."""
    # At r = (9*10^16 - 1) / (5*10^16) < 9/5, IEEE-754 float rounds r + sqrt(r*(r-1)) to 3.0!
    p_border = 9 * (10**16) - 1
    q_border = 5 * (10**16)
    float_rr = p_border / q_border
    float_evalue = float_rr + math.sqrt(float_rr * (float_rr - 1.0))
    assert float_evalue >= 3.0  # Demonstrates IEEE-754 upward float optimism!

    # Exact integer isqrt floor strictly proves E_floor < 3/1 -> BLACK_CONFOUNDING_SUBTHRESHOLD!
    rr_str = f"{p_border}/{q_border}"
    edges = [("X", "M"), ("M", "Y")]
    r_res = evaluate_confounding(
        rr_str,
        ci_low=rr_str,
        ci_high="3/1",
        c_max="3/1",
        mechanism_edges=edges,
        use_rust=True,
    )
    p_res = evaluate_confounding(
        rr_str,
        ci_low=rr_str,
        ci_high="3/1",
        c_max="3/1",
        mechanism_edges=edges,
        use_rust=False,
    )
    assert r_res == p_res
    assert r_res["verdict"] == "BLACK"
    assert r_res["reason_code"] == "BLACK_CONFOUNDING_SUBTHRESHOLD"
    ef_num, ef_den = r_res["causal_evalue"]["ci_evalue_floor"].split("/")
    assert Fraction(int(ef_num), int(ef_den)) < Fraction(3, 1)


def test_poka_yoke_fmea_352_01_post_hoc_sesoi_mutation_rejected() -> None:
    """FMEA-352-01: Any post-hoc mutation of Stage-1 sesoi_delta triggers BLACK_POST_HOC_TAMPER."""
    sealed = seal_contract(
        contract_id="stage1-reg",
        observable_metric="p99_drift",
        falsifier_predicate="abs(p99_drift) >= 1/100 or err >= 5/100",
        sesoi_delta="1/100",
        tripwires=[{"direction": "upper", "id": "K1", "metric": "err", "trip_bound": "5/100"}],
    )["contract"]

    tampered = dict(sealed)
    tampered["sesoi_delta"] = "2/100"  # Ad-hoc goalpost shift after seeing [-3/200, 3/200]
    r = verify_tost_tripwire(tampered, ci_low="-3/200", ci_high="3/200", use_rust=True)
    p = verify_tost_tripwire(tampered, ci_low="-3/200", ci_high="3/200", use_rust=False)
    assert r == p
    assert r["verdict"] == "BLACK"
    assert r["reason_code"] == "BLACK_POST_HOC_TAMPER"
    assert r["seal_valid"] is False


def test_poka_yoke_fmea_352_02_strict_rational_tost_boundary_inequality() -> None:
    """FMEA-352-02: Boundary equality CI_low == -Delta or CI_high == +Delta is rejected strictly."""
    sealed = seal_contract(
        contract_id="strict-tost",
        observable_metric="delta",
        falsifier_predicate="abs(delta) >= 1/100 or err >= 5/100",
        sesoi_delta="1/100",
        tripwires=[{"direction": "upper", "id": "K1", "metric": "err", "trip_bound": "5/100"}],
    )["contract"]

    # Lower boundary equality CI_low == -1/100 -> BLACK
    r_lo = verify_tost_tripwire(sealed, ci_low="-1/100", ci_high="0/1", use_rust=True)
    p_lo = verify_tost_tripwire(sealed, ci_low="-1/100", ci_high="0/1", use_rust=False)
    assert r_lo == p_lo
    assert r_lo["verdict"] == "BLACK" and r_lo["tost_equivalent"] is False
    assert r_lo["unruled_out_effect_witness"] == "-1/100"

    # Upper boundary equality CI_high == +1/100 -> BLACK
    r_hi = verify_tost_tripwire(sealed, ci_low="0/1", ci_high="1/100", use_rust=True)
    p_hi = verify_tost_tripwire(sealed, ci_low="0/1", ci_high="1/100", use_rust=False)
    assert r_hi == p_hi
    assert r_hi["verdict"] == "BLACK" and r_hi["tost_equivalent"] is False
    assert r_hi["unruled_out_effect_witness"] == "1/100"

    # Strictly inside (-1/100, +1/100) by 10^-8 -> WHITE
    r_in = verify_tost_tripwire(
        sealed, ci_low="-999999/100000000", ci_high="999999/100000000", use_rust=True
    )
    p_in = verify_tost_tripwire(
        sealed, ci_low="-999999/100000000", ci_high="999999/100000000", use_rust=False
    )
    assert r_in == p_in and r_in["verdict"] == "WHITE"


def test_poka_yoke_fmea_352_03_absorbing_schmitt_latch_no_unhalt() -> None:
    """FMEA-352-03: Once tripwire hits trip_bound, latch stays BLACK even after metric recovers."""
    sealed = seal_contract(
        contract_id="schmitt-latch",
        observable_metric="lat",
        falsifier_predicate="abs(lat) >= 1/100 or err >= 5/100",
        sesoi_delta="1/100",
        tripwires=[
            {
                "direction": "upper",
                "id": "KILL-ERR",
                "metric": "err",
                "reset_bound": "3/100",
                "trip_bound": "5/100",
            }
        ],
    )["contract"]

    observations = [
        {"metrics": {"err": "4/100"}, "tick": 1},  # Hysteresis warning band [3/100, 5/100)
        {"metrics": {"err": "5/100"}, "tick": 2},  # Outer trip bound reached -> permanent latch!
        {"metrics": {"err": "1/100"}, "tick": 3},  # Metric recovers below reset_bound
        {"metrics": {"err": "0/1"}, "tick": 4},  # Metric drops to zero
    ]
    r = verify_tost_tripwire(
        sealed, ci_low="-1/500", ci_high="1/500", observations=observations, use_rust=True
    )
    p = verify_tost_tripwire(
        sealed, ci_low="-1/500", ci_high="1/500", observations=observations, use_rust=False
    )
    assert r == p
    assert r["verdict"] == "BLACK"
    assert r["reason_code"] == "BLACK_TRIPWIRE_HALT"
    assert r["latched"] is True
    assert r["breaching_tripwire"]["tick"] == 2
    assert r["breaching_tripwire"]["observed_value"] == "1/20"
