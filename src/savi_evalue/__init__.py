"""Exact-rational scientific inference engine: SAVI martingales, confounding E-values, and TOST."""

from __future__ import annotations

from savi_evalue.confound_bound import evaluate_confounding, vanderweele_evalue_floor
from savi_evalue.contracts import (
    CausalRiskRatio,
    HomonymTypeError,
    SaviBettingEValue,
    VanderWeeleCausalEValue,
    invariant_contract,
    rule_contract,
)
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.pipeline import audit_study
from savi_evalue.report import (
    render_ascii_report,
    render_html_certificate,
    render_svg_certificate,
)
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale, seal_bet_tape

__version__ = "0.1.0"

__all__ = [
    "CausalRiskRatio",
    "HomonymTypeError",
    "SaviBettingEValue",
    "VanderWeeleCausalEValue",
    "__version__",
    "audit_study",
    "ebh_fdr",
    "evaluate_confounding",
    "invariant_contract",
    "monitor_martingale",
    "render_ascii_report",
    "render_html_certificate",
    "render_svg_certificate",
    "rule_contract",
    "seal_bet_tape",
    "seal_contract",
    "vanderweele_evalue_floor",
    "verify_tost_tripwire",
]
