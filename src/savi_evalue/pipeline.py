"""Unified scientific inference pipeline chaining Ville SAVI, VanderWeele E-values, and TOST."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from savi_evalue.confound_bound import evaluate_confounding
from savi_evalue.contracts import sanitize_text_fail_closed, with_receipt
from savi_evalue.falsify_tripwire import verify_tost_tripwire
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale


def _run_martingale_plane(cfg: Mapping[str, Any], use_rust: bool) -> dict[str, Any]:
    return monitor_martingale(
        cfg["steps"],
        alpha=cfg.get("alpha", "1/20"),
        support_min=cfg.get("support_min", "0/1"),
        support_max=cfg.get("support_max", "1/1"),
        null_mean=cfg.get("null_mean", "1/2"),
        stop_on_crossing=bool(cfg.get("stop_on_crossing", False)),
        committed_bets_sha256=cfg.get("committed_bets_sha256"),
        use_rust=use_rust,
    )


def _run_ebh_plane(cfg: Mapping[str, Any], use_rust: bool) -> dict[str, Any]:
    return ebh_fdr(
        cfg["e_values"],
        alpha=cfg.get("alpha", "1/20"),
        use_rust=use_rust,
    )


def _run_confounding_plane(cfg: Mapping[str, Any], use_rust: bool) -> dict[str, Any]:
    return evaluate_confounding(
        cfg["point_rr"],
        ci_low=cfg["ci_low"],
        ci_high=cfg["ci_high"],
        c_max=cfg.get("c_max", "2/1"),
        exposure=str(cfg.get("exposure", "X")),
        outcome=str(cfg.get("outcome", "Y")),
        mechanism_edges=cfg.get("mechanism_edges", ()),
        conditioned_nodes=cfg.get("conditioned_nodes", ()),
        use_rust=use_rust,
    )


def _run_tripwire_plane(cfg: Mapping[str, Any], use_rust: bool) -> dict[str, Any]:
    return verify_tost_tripwire(
        cfg["contract"],
        ci_low=cfg["ci_low"],
        ci_high=cfg["ci_high"],
        observations=cfg.get("observations", ()),
        expected_seal_sha256=cfg.get("expected_seal_sha256"),
        prior_latched=bool(cfg.get("prior_latched", False)),
        nhst_p_value=cfg.get("nhst_p_value"),
        use_rust=use_rust,
    )


def audit_study(
    study: Mapping[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Audit a scientific study across GREEN (SAVI), BLUE-1 (confounding), and BLUE-2 (TOST)."""
    study_id = sanitize_text_fail_closed(
        str(study.get("study_id", "study-audit")), label="study_id"
    ).strip()
    if not study_id:
        raise ValueError("MISSING_STUDY_ID")

    planes: dict[str, dict[str, Any]] = {}
    if isinstance(study.get("martingale"), Mapping):
        planes["ville_savi"] = _run_martingale_plane(study["martingale"], use_rust)
    if isinstance(study.get("ebh"), Mapping):
        planes["ebh_fdr"] = _run_ebh_plane(study["ebh"], use_rust)
    if isinstance(study.get("confounding"), Mapping):
        planes["confound_bound"] = _run_confounding_plane(study["confounding"], use_rust)
    if isinstance(study.get("tripwire"), Mapping):
        planes["falsify_tripwire"] = _run_tripwire_plane(study["tripwire"], use_rust)

    if not planes:
        raise ValueError("EMPTY_STUDY_PIPELINE: provide at least one inference plane")

    failed_planes = sorted(name for name, res in planes.items() if res.get("verdict") != "WHITE")
    verdict = "WHITE" if not failed_planes else "BLACK"
    reason_code = (
        "WHITE_STUDY_CORROBORATED"
        if verdict == "WHITE"
        else f"BLACK_PLANE_FAILURE:{','.join(failed_planes)}"
    )
    return with_receipt(
        {
            "evaluated_planes": sorted(planes.keys()),
            "failed_planes": failed_planes,
            "ok": True,
            "planes": planes,
            "reason_code": reason_code,
            "study_id": study_id,
            "verdict": verdict,
        }
    )
