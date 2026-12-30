"""Tier-3 Property tests: Ville optional stopping, isqrt floor bound, latch, and 1:1 parity."""

from __future__ import annotations

import math
from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from savi_evalue.confound_bound import evaluate_confounding, vanderweele_evalue_floor
from savi_evalue.contracts import canonical_json, format_rational
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale


def _splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return state, z ^ (z >> 31)


def test_property_ville_optional_stopping_type_i_error_bound() -> None:
    """Under fair Bernoulli(1/2) H0, adversarial peeking at every step rejects <= alpha + margin."""
    alpha = Fraction(1, 20)  # 0.05
    trials = 2_000
    horizon = 40
    false_rejections = 0
    rng_state = 0x5A71E7A10E2026

    for _ in range(trials):
        steps = []
        for _ in range(horizon):
            rng_state, rand_u64 = _splitmix64(rng_state)
            bit = rand_u64 & 1
            steps.append({"bet_fraction": "2/5", "outcome": f"{bit}/1"})
        res = monitor_martingale(steps, alpha="1/20", stop_on_crossing=True, use_rust=True)
        if res["verdict"] == "WHITE":
            false_rejections += 1

    empirical_rate = Fraction(false_rejections, trials)
    # Ville's inequality bounds true P_H0(exists t: M_t >= 20) <= 0.05; allow finite-MC slack 0.015.
    assert empirical_rate <= alpha + Fraction(15, 1000)


@settings(max_examples=80, deadline=None, database=None)
@given(
    num=st.integers(min_value=1, max_value=10_000_000),
    den=st.integers(min_value=1, max_value=10_000_000),
)
def test_property_isqrt_floor_never_exceeds_algebraic_vanderweele_evalue(
    num: int,
    den: int,
) -> None:
    """Algebraic proof: (q * E_floor - p)^2 <= p * (p - q) < (q * E_ceil - p)^2 for all r >= 1."""
    p_in, q_in = (num, den) if num >= den else (den, num)
    r = Fraction(p_in, q_in)
    e_floor, e_ceil, cert = vanderweele_evalue_floor(r)

    assert e_floor >= Fraction(1, 1)
    assert e_floor <= e_ceil
    # Exact rational algebraic verification without floats:
    # E_floor <= r + sqrt(r*(r-1))  <=>  (E_floor - r) <= sqrt(r*(r-1))
    diff_floor = e_floor - r
    assert diff_floor >= 0
    assert diff_floor * diff_floor <= r * (r - 1)

    diff_ceil = e_ceil - r
    if cert["exact_square"]:
        assert diff_ceil * diff_ceil == r * (r - 1)
    else:
        assert diff_ceil * diff_ceil > r * (r - 1)


@settings(max_examples=50, deadline=None, database=None)
@given(
    ticks=st.lists(st.integers(min_value=0, max_value=100), min_size=1, max_size=25),
)
def test_property_absorbing_schmitt_latch_monotonicity(ticks: list[int]) -> None:
    """Once any prefix of observations trips trip_bound, no suffix can ever un-latch."""
    sealed = seal_contract(
        contract_id="prop-latch",
        observable_metric="lat",
        falsifier_predicate="abs(lat) >= 1/100 or err >= 50/100",
        sesoi_delta="1/100",
        tripwires=[
            {
                "direction": "upper",
                "id": "TW1",
                "metric": "err",
                "reset_bound": "30/100",
                "trip_bound": "50/100",
            }
        ],
        use_rust=True,
    )["contract"]

    ever_latched = False
    for prefix_len in range(1, len(ticks) + 1):
        obs = [
            {"metrics": {"err": f"{val}/100"}, "tick": i + 1}
            for i, val in enumerate(ticks[:prefix_len])
        ]
        res_r = verify_tost_tripwire(
            sealed, ci_low="-1/200", ci_high="1/200", observations=obs, use_rust=True
        )
        res_p = verify_tost_tripwire(
            sealed, ci_low="-1/200", ci_high="1/200", observations=obs, use_rust=False
        )
        assert canonical_json(res_r) == canonical_json(res_p)
        if any(v >= 50 for v in ticks[:prefix_len]):
            ever_latched = True
        if ever_latched:
            assert res_r["latched"] is True
            assert res_r["verdict"] == "BLACK"
            assert res_r["reason_code"] == "BLACK_TRIPWIRE_HALT"


@settings(max_examples=40, deadline=None, database=None)
@given(
    bets=st.lists(
        st.tuples(
            st.integers(min_value=-9, max_value=9),
            st.integers(min_value=0, max_value=10),
        ),
        min_size=1,
        max_size=25,
    ),
    e_vals=st.lists(st.integers(min_value=0, max_value=120), min_size=1, max_size=15),
    rr_num=st.integers(min_value=1, max_value=50),
    rr_den=st.integers(min_value=1, max_value=50),
)
def test_property_rust_vs_python_1to1_canonical_sha256_parity(
    bets: list[tuple[int, int]],
    e_vals: list[int],
    rr_num: int,
    rr_den: int,
) -> None:
    """Rust worker and --no-rust Python fallback emit identical canonical JSON and SHA-256."""
    # 1. Martingale parity (bets in [-9/10, 9/10] on [0, 1] with mu_0 = 1/2 are admissible)
    steps = [
        {"bet_fraction": f"{b}/10", "outcome": f"{x}/10"}
        for b, x in bets
    ]
    m_rust = monitor_martingale(steps, alpha="1/20", use_rust=True)
    m_py = monitor_martingale(steps, alpha="1/20", use_rust=False)
    assert canonical_json(m_rust) == canonical_json(m_py)
    assert m_rust["receipt_sha256"] == m_py["receipt_sha256"]

    # 2. e-BH parity
    ebh_inputs = [f"{v}/3" for v in e_vals]
    e_rust = ebh_fdr(ebh_inputs, alpha="1/20", use_rust=True)
    e_py = ebh_fdr(ebh_inputs, alpha="1/20", use_rust=False)
    assert canonical_json(e_rust) == canonical_json(e_py)

    # 3. Confounding parity (handle both protective < 1 and risk >= 1)
    pt = Fraction(rr_num, rr_den)
    lo = pt * Fraction(4, 5)
    hi = pt * Fraction(6, 5)
    edges = [("X", "M"), ("M", "Y")] if (math.gcd(rr_num, rr_den) == 1) else []
    c_rust = evaluate_confounding(
        format_rational(pt),
        ci_low=format_rational(lo),
        ci_high=format_rational(hi),
        c_max="2/1",
        mechanism_edges=edges,
        use_rust=True,
    )
    c_py = evaluate_confounding(
        format_rational(pt),
        ci_low=format_rational(lo),
        ci_high=format_rational(hi),
        c_max="2/1",
        mechanism_edges=edges,
        use_rust=False,
    )
    assert canonical_json(c_rust) == canonical_json(c_py)
