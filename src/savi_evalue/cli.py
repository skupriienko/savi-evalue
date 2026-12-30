"""Command-line interface for savi-evalue."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from savi_evalue import __version__
from savi_evalue.confound_bound import evaluate_confounding
from savi_evalue.contracts import MAX_STDIN_BYTES, sanitize_text_fail_closed
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.pipeline import audit_study
from savi_evalue.report import (
    render_ascii_report,
    render_html_certificate,
    render_svg_certificate,
)
from savi_evalue.rust_bridge import call_rust_worker, find_worker_binary
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale


def _read_bounded_json(path_str: str) -> dict[str, Any]:
    if path_str == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw_bytes) > MAX_STDIN_BYTES:
            raise ValueError(f"PAYLOAD_TOO_LARGE: stdin exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(raw_bytes.decode("utf-8"), label="stdin")
    else:
        path = Path(path_str)
        if path.stat().st_size > MAX_STDIN_BYTES:
            raise ValueError(f"PAYLOAD_TOO_LARGE: {path} exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(path.read_text(encoding="utf-8"), label=str(path))
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("EXPECTED_JSON_OBJECT")
    return data


def _add_common_flags(sub_p: argparse.ArgumentParser) -> None:
    sub_p.add_argument("--json", action="store_true", dest="as_json")
    sub_p.add_argument("--no-rust", action="store_true")
    sub_p.add_argument(
        "--format",
        choices=("json", "ascii", "svg", "html"),
        default="json",
        dest="out_format",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="savi-evalue",
        description="Exact-rational SAVI supermartingale, VanderWeele E-value, and TOST engine.",
    )
    parser.add_argument("--version", action="version", version=f"savi-evalue {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_mm = sub.add_parser("monitor-martingale", help="Run exact-rational Ville supermartingale.")
    p_mm.add_argument("input", help="Path to martingale JSON or '-' for stdin.")
    _add_common_flags(p_mm)

    p_ebh = sub.add_parser("ebh-fdr", help="Run Wang-Ramdas exact-rational e-BH FDR control.")
    p_ebh.add_argument("input", help="Path to e-BH JSON or '-' for stdin.")
    _add_common_flags(p_ebh)

    p_cb = sub.add_parser(
        "prove-confounding",
        help="Run VanderWeele-Ding floor E-value and Russo-Williamson mechanistic DAG gate.",
    )
    p_cb.add_argument("input", help="Path to confounding JSON or '-' for stdin.")
    _add_common_flags(p_cb)

    p_sc = sub.add_parser("seal-contract", help="Seal a pre-data Popperian TOST + Klein contract.")
    p_sc.add_argument("input", help="Path to Stage-1 contract JSON or '-' for stdin.")
    p_sc.add_argument("--output", default=None, help="Optional path to write sealed contract JSON.")
    p_sc.add_argument("--min-tripwires", type=int, default=1)
    _add_common_flags(p_sc)

    p_vt = sub.add_parser(
        "verify-tripwire",
        help="Verify Stage-1 SHA-256 contract seal, TOST equivalence, and Schmitt kill tripwires.",
    )
    p_vt.add_argument("input", help="Path to post-data verification JSON or '-' for stdin.")
    p_vt.add_argument("--contract", default=None, help="Optional separate sealed contract JSON.")
    p_vt.add_argument("--expected-seal", default=None, help="Optional pinned SHA-256 contract hex.")
    _add_common_flags(p_vt)

    p_as = sub.add_parser("audit-study", help="Run unified GREEN + BLUE-1 + BLUE-2 study audit.")
    p_as.add_argument("input", help="Path to study JSON or '-' for stdin.")
    _add_common_flags(p_as)

    p_doc = sub.add_parser("doctor", help="Report Python and Pure Safe Rust worker health.")
    _add_common_flags(p_doc)
    return parser


def run_doctor(*, use_rust: bool = True) -> dict[str, Any]:
    """Check Python runtime and Pure Safe Rust worker health."""
    worker = find_worker_binary()
    ping = call_rust_worker({"cmd": "ping"}) if (use_rust and worker) else None
    ver = sys.version_info
    return {
        "backend_active": "rust" if (use_rust and ping and ping.get("ok")) else "python",
        "ok": True,
        "python_version": f"{ver.major}.{ver.minor}.{ver.micro}",
        "rust_worker_healthy": bool(ping and ping.get("ok")) if use_rust else False,
        "rust_worker_path": str(worker) if worker else None,
        "version": __version__,
    }


def _cmd_monitor_martingale(
    payload: dict[str, Any], _args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    return monitor_martingale(
        payload["steps"],
        alpha=payload.get("alpha", "1/20"),
        support_min=payload.get("support_min", "0/1"),
        support_max=payload.get("support_max", "1/1"),
        null_mean=payload.get("null_mean", "1/2"),
        stop_on_crossing=bool(payload.get("stop_on_crossing", False)),
        committed_bets_sha256=payload.get("committed_bets_sha256"),
        use_rust=use_rust,
    )


def _cmd_ebh_fdr(
    payload: dict[str, Any], _args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    return ebh_fdr(payload["e_values"], alpha=payload.get("alpha", "1/20"), use_rust=use_rust)


def _cmd_prove_confounding(
    payload: dict[str, Any], _args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    return evaluate_confounding(
        payload,
        c_max=payload.get("c_max", "2/1"),
        exposure=str(payload.get("exposure", "X")),
        outcome=str(payload.get("outcome", "Y")),
        mechanism_edges=payload.get("mechanism_edges", ()),
        conditioned_nodes=payload.get("conditioned_nodes", ()),
        use_rust=use_rust,
    )


def _cmd_seal_contract(
    payload: dict[str, Any], args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    src = payload["contract"] if isinstance(payload.get("contract"), dict) else payload
    res = seal_contract(src, min_tripwires=int(args.min_tripwires), use_rust=use_rust)
    if args.output:
        Path(str(args.output)).write_text(
            json.dumps(res["contract"], indent=2, sort_keys=True) + "\n"
        )
    return res


def _cmd_verify_tripwire(
    payload: dict[str, Any], args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    contract_obj = (
        _read_bounded_json(str(args.contract)) if args.contract else dict(payload["contract"])
    )
    return verify_tost_tripwire(
        contract_obj,
        ci_low=payload["ci_low"],
        ci_high=payload["ci_high"],
        observations=payload.get("observations", ()),
        expected_seal_sha256=args.expected_seal or payload.get("expected_seal_sha256"),
        prior_latched=bool(payload.get("prior_latched", False)),
        nhst_p_value=payload.get("nhst_p_value"),
        use_rust=use_rust,
    )


def _cmd_audit_study(
    payload: dict[str, Any], _args: argparse.Namespace, use_rust: bool
) -> dict[str, Any]:
    return audit_study(payload, use_rust=use_rust)


_CLI_HANDLERS = {
    "audit-study": _cmd_audit_study,
    "ebh-fdr": _cmd_ebh_fdr,
    "monitor-martingale": _cmd_monitor_martingale,
    "prove-confounding": _cmd_prove_confounding,
    "seal-contract": _cmd_seal_contract,
    "verify-tripwire": _cmd_verify_tripwire,
}


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    use_rust = not bool(getattr(args, "no_rust", False))
    cmd = str(args.command)
    if cmd == "doctor":
        return run_doctor(use_rust=use_rust)
    payload = _read_bounded_json(str(args.input))
    return _CLI_HANDLERS[cmd](payload, args, use_rust)


def _format_output(result: dict[str, Any], args: argparse.Namespace) -> str:
    fmt = "json" if getattr(args, "as_json", False) else str(getattr(args, "out_format", "json"))
    if fmt == "ascii":
        return render_ascii_report(result)
    if fmt == "svg":
        return render_svg_certificate(result)
    if fmt == "html":
        return render_html_certificate(result)
    return json.dumps(result, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for savi-evalue."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        result = _dispatch(args)
    except (ValueError, KeyError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc), "ok": False}, sort_keys=True))
        return 2
    print(_format_output(result, args))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
