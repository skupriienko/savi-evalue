"""BLUE-1: Exact floor-rational VanderWeele-Ding E-value & Russo-Williamson mechanistic gate."""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Mapping, Sequence
from fractions import Fraction
from typing import Any

from savi_evalue.contracts import (
    MAX_DAG_NODES,
    CausalRiskRatio,
    RationalInput,
    VanderWeeleCausalEValue,
    ensure_causal_domain,
    format_rational,
    parse_rational,
    sanitize_text_fail_closed,
    with_receipt,
)
from savi_evalue.rust_bridge import call_rust_worker


def vanderweele_evalue_floor(
    rr_ge_one: RationalInput,
) -> tuple[Fraction, Fraction, dict[str, Any]]:
    """Compute exact integer-isqrt floor lower bound <= RR + sqrt(RR * (RR - 1)) for RR >= 1."""
    r = parse_rational(rr_ge_one, label="rr_ge_one")
    if r < 1:
        raise ValueError("NORMALIZED_RR_MUST_BE_AT_LEAST_ONE")
    p = r.numerator
    q = r.denominator
    scale = 1_000_000 if p < (1 << 43) else 1
    radicand = p * (p - q) * scale * scale
    root_floor = math.isqrt(radicand)
    exact_square = root_floor * root_floor == radicand

    f_den = q * scale
    e_floor = Fraction(p * scale + root_floor, f_den)
    e_ceil = e_floor if exact_square else Fraction(p * scale + root_floor + 1, f_den)
    cert: dict[str, Any] = {
        "exact_square": exact_square,
        "isqrt_floor_str": str(root_floor),
        "radicand_str": str(radicand),
        "scale": scale,
    }
    return e_floor, e_ceil, cert


def _normalize_edges(edges: Sequence[Mapping[str, Any] | Sequence[str]]) -> list[dict[str, Any]]:
    norm: list[dict[str, Any]] = []
    for item in edges:
        if isinstance(item, Mapping):
            src = sanitize_text_fail_closed(str(item.get("src", "")), label="src").strip()
            dst = sanitize_text_fail_closed(str(item.get("dst", "")), label="dst").strip()
            contradicted = bool(item.get("contradicted", False))
        elif len(item) == 2:
            src = sanitize_text_fail_closed(str(item[0]), label="src").strip()
            dst = sanitize_text_fail_closed(str(item[1]), label="dst").strip()
            contradicted = False
        else:
            raise ValueError("INVALID_MECHANISM_EDGE")
        if not src or not dst:
            raise ValueError("EMPTY_EDGE_ENDPOINT")
        norm.append({"contradicted": contradicted, "dst": dst, "src": src})
    return norm


def _find_cycle_nodes(
    nodes: set[str],
    adj_all: dict[str, set[str]],
    self_loop_node: str,
) -> list[str]:
    in_deg: dict[str, int] = {n: 0 for n in sorted(nodes)}
    for targets in adj_all.values():
        for dst in targets:
            in_deg[dst] += 1
    queue: deque[str] = deque(n for n, d in in_deg.items() if d == 0)
    while queue:
        u = queue.popleft()
        for v in sorted(adj_all[u]):
            in_deg[v] -= 1
            if in_deg[v] == 0:
                queue.append(v)
    cyc = sorted(n for n, d in in_deg.items() if d > 0)
    if not cyc and self_loop_node:
        cyc.append(self_loop_node)
    return cyc


def _find_collider_violations(
    parents: dict[str, set[str]],
    adj_all: dict[str, set[str]],
    conditioned: set[str],
) -> list[str]:
    if not conditioned:
        return []
    forbidden: set[str] = set()
    queue: deque[str] = deque()
    for node in sorted(parents):
        if len(parents[node]) >= 2:
            forbidden.add(node)
            queue.append(node)
    while queue:
        u = queue.popleft()
        for v in sorted(adj_all[u]):
            if v not in forbidden:
                forbidden.add(v)
                queue.append(v)
    return sorted(n for n in conditioned if n in forbidden)


def _shortest_pathway(
    exposure: str,
    outcome: str,
    adj_valid: dict[str, set[str]],
) -> list[str] | None:
    prev: dict[str, str] = {}
    visited = {exposure}
    queue: deque[str] = deque([exposure])
    while queue:
        u = queue.popleft()
        if u == outcome:
            path = [outcome]
            cur = outcome
            while cur in prev:
                cur = prev[cur]
                path.append(cur)
            path.reverse()
            return path
        for v in sorted(adj_valid[u]):
            if v not in visited:
                visited.add(v)
                prev[v] = u
                queue.append(v)
    return None


def _build_dag_structures(
    exposure: str,
    outcome: str,
    norm_edges: list[dict[str, Any]],
) -> tuple[
    set[str],
    dict[str, set[str]],
    dict[str, set[str]],
    dict[str, set[str]],
    str,
    bool,
]:
    nodes = {exposure, outcome}
    for e in norm_edges:
        nodes.add(str(e["src"]))
        nodes.add(str(e["dst"]))
    if len(nodes) > MAX_DAG_NODES:
        raise ValueError("DAG_NODE_LIMIT_EXCEEDED")
    has_masking = any(bool(e["contradicted"]) for e in norm_edges)
    adj_all: dict[str, set[str]] = {n: set() for n in nodes}
    adj_valid: dict[str, set[str]] = {n: set() for n in nodes}
    parents: dict[str, set[str]] = {n: set() for n in nodes}
    self_loop_node = ""
    for e in norm_edges:
        src, dst = str(e["src"]), str(e["dst"])
        if src == dst and not self_loop_node:
            self_loop_node = src
        adj_all[src].add(dst)
        parents[dst].add(src)
        if not e["contradicted"]:
            adj_valid[src].add(dst)
    return nodes, adj_all, adj_valid, parents, self_loop_node, has_masking


def _mech_failure_kind(
    is_acyclic: bool, has_masking: bool, colliders: list[str]
) -> str:
    if not is_acyclic:
        return "CYCLIC_MECHANISM_DAG"
    if has_masking:
        return "MASKING_CONTRADICTION"
    if colliders:
        return "COLLIDER_CONDITIONING"
    return "MISSING_MECHANISTIC_PATHWAY"


def _audit_mechanism_python(
    exposure: str,
    outcome: str,
    norm_edges: list[dict[str, Any]],
    conditioned: set[str],
) -> tuple[bool, list[str] | None, dict[str, Any] | None]:
    nodes, adj_all, adj_valid, parents, self_loop_node, has_masking = _build_dag_structures(
        exposure, outcome, norm_edges
    )
    cycle_nodes = _find_cycle_nodes(nodes, adj_all, self_loop_node)
    is_acyclic = not cycle_nodes
    colliders = _find_collider_violations(parents, adj_all, conditioned)
    pathway = _shortest_pathway(exposure, outcome, adj_valid)
    if is_acyclic and (not has_masking) and (not colliders) and (pathway is not None):
        return True, pathway, None
    witness: dict[str, Any] = {
        "cycle_nodes": cycle_nodes,
        "has_masking": has_masking,
        "has_pathway": pathway is not None,
        "kind": _mech_failure_kind(is_acyclic, has_masking, colliders),
        "violating_colliders": colliders,
    }
    return False, pathway, witness


def _resolve_confound_verdict(
    confounding_ok: bool, mech_ok: bool, null_straddled: bool
) -> tuple[str, str]:
    if confounding_ok and mech_ok:
        return "WHITE", "WHITE_DUAL_EVIDENCE_ROBUST"
    if (not confounding_ok) and (not mech_ok):
        return "BLACK", "BLACK_DUAL_AXIS_FAILURE"
    if not confounding_ok:
        code = "BLACK_NULL_STRADDLED_CI" if null_straddled else "BLACK_CONFOUNDING_SUBTHRESHOLD"
        return "BLACK", code
    return "BLACK", "BLACK_BROKEN_MECHANISM"


def _evaluate_confounding_python(
    point_f: Fraction,
    low_f: Fraction,
    high_f: Fraction,
    c_max_f: Fraction,
    exp_s: str,
    out_s: str,
    norm_edges: list[dict[str, Any]],
    cond_set: set[str],
) -> dict[str, Any]:
    protective = point_f < 1
    null_straddled = low_f <= 1 <= high_f
    norm_point = (Fraction(1, 1) / point_f) if protective else point_f
    norm_ci = (
        Fraction(1, 1)
        if null_straddled
        else ((Fraction(1, 1) / high_f) if protective else low_f)
    )
    pt_floor, _, _ = vanderweele_evalue_floor(norm_point)
    ci_floor, ci_ceil, ci_cert = vanderweele_evalue_floor(norm_ci)
    confounding_ok = ci_floor >= c_max_f
    mech_ok, pathway, mech_witness = _audit_mechanism_python(exp_s, out_s, norm_edges, cond_set)
    verdict, reason = _resolve_confound_verdict(confounding_ok, mech_ok, null_straddled)
    nullifying = (
        None
        if confounding_ok
        else {"rr_uy": format_rational(ci_ceil), "rr_xu": format_rational(ci_ceil)}
    )
    return with_receipt(
        {
            "broken_mechanism_witness": mech_witness,
            "c_max": format_rational(c_max_f),
            "causal_evalue": VanderWeeleCausalEValue(pt_floor, ci_floor).to_dict(),
            "confounding_ok": confounding_ok,
            "isqrt_certificate": ci_cert,
            "mechanism_ok": mech_ok,
            "normalized_ci_limit": format_rational(norm_ci),
            "null_straddled": null_straddled,
            "nullifying_confounder": nullifying,
            "ok": True,
            "pathway": pathway,
            "protective_inverted": protective,
            "reason_code": reason,
            "verdict": verdict,
        }
    )


def _extract_rr_triple(
    risk_ratio: CausalRiskRatio | Mapping[str, Any] | RationalInput,
    ci_low: RationalInput | None,
    ci_high: RationalInput | None,
) -> tuple[Fraction, Fraction, Fraction]:
    if isinstance(risk_ratio, CausalRiskRatio):
        return risk_ratio.point_rr, risk_ratio.ci_low, risk_ratio.ci_high
    if isinstance(risk_ratio, Mapping):
        return (
            parse_rational(risk_ratio["point_rr"], label="point_rr"),
            parse_rational(risk_ratio["ci_low"], label="ci_low"),
            parse_rational(risk_ratio["ci_high"], label="ci_high"),
        )
    if ci_low is None or ci_high is None:
        raise ValueError("ci_low and ci_high required when risk_ratio is scalar")
    return (
        parse_rational(risk_ratio, label="point_rr"),
        parse_rational(ci_low, label="ci_low"),
        parse_rational(ci_high, label="ci_high"),
    )


def evaluate_confounding(
    risk_ratio: CausalRiskRatio | Mapping[str, Any] | RationalInput,
    *,
    ci_low: RationalInput | None = None,
    ci_high: RationalInput | None = None,
    c_max: RationalInput = "2/1",
    exposure: str = "X",
    outcome: str = "Y",
    mechanism_edges: Sequence[Mapping[str, Any] | Sequence[str]] = (),
    conditioned_nodes: Sequence[str] = (),
    use_rust: bool = True,
) -> dict[str, Any]:
    """Run VanderWeele-Ding floor E-value and Russo-Williamson mechanistic DAG gate."""
    ensure_causal_domain(risk_ratio)
    pt_f, lo_f, hi_f = _extract_rr_triple(risk_ratio, ci_low, ci_high)
    if lo_f <= 0 or not (lo_f <= pt_f <= hi_f):
        raise ValueError("INVALID_CI_ORDERING")
    c_max_f = parse_rational(c_max, label="c_max")
    if c_max_f < 1:
        raise ValueError("INVALID_C_MAX")
    exp_s = sanitize_text_fail_closed(exposure, label="exposure").strip()
    out_s = sanitize_text_fail_closed(outcome, label="outcome").strip()
    if not exp_s or not out_s or exp_s == out_s:
        raise ValueError("INVALID_EXPOSURE_OR_OUTCOME")
    norm_edges = _normalize_edges(mechanism_edges)
    cond_set = {
        sanitize_text_fail_closed(str(c), label="conditioned_node").strip()
        for c in conditioned_nodes
        if str(c).strip()
    }
    if use_rust:
        rust_res = call_rust_worker(
            {
                "c_max": format_rational(c_max_f),
                "ci_high": format_rational(hi_f),
                "ci_low": format_rational(lo_f),
                "cmd": "confound_bound",
                "conditioned_nodes": sorted(cond_set),
                "exposure": exp_s,
                "mechanism_edges": norm_edges,
                "outcome": out_s,
                "point_rr": format_rational(pt_f),
            }
        )
        if rust_res is not None:
            return rust_res
    return _evaluate_confounding_python(
        pt_f, lo_f, hi_f, c_max_f, exp_s, out_s, norm_edges, cond_set
    )
