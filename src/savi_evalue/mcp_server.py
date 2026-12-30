"""Stdio JSON-RPC 2.0 MCP server for savi-evalue."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from savi_evalue import __version__
from savi_evalue.cli import run_doctor
from savi_evalue.confound_bound import evaluate_confounding
from savi_evalue.contracts import MAX_STDIN_BYTES, MAX_WIRE_CHARS, sanitize_text_fail_closed
from savi_evalue.falsify_tripwire import seal_contract, verify_tost_tripwire
from savi_evalue.pipeline import audit_study
from savi_evalue.ville_savi import ebh_fdr, monitor_martingale

TOOLS: list[dict[str, Any]] = [
    {
        "name": "savi_evalue_step_martingale",
        "description": "Evaluate exact-rational Ville supermartingale with filtration guards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {"type": "array", "items": {"type": "object"}},
                "alpha": {"type": "string"},
                "support_min": {"type": "string"},
                "support_max": {"type": "string"},
                "null_mean": {"type": "string"},
                "stop_on_crossing": {"type": "boolean"},
                "committed_bets_sha256": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "savi_evalue_ebh_fdr",
        "description": "Run Wang-Ramdas exact-rational e-BH FDR gate under arbitrary dependence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "e_values": {"type": "array", "items": {"type": "string"}},
                "alpha": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["e_values"],
        },
    },
    {
        "name": "savi_evalue_confound_bound",
        "description": "Compute VanderWeele-Ding floor E-value and Russo-Williamson DAG gate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "point_rr": {"type": "string"},
                "ci_low": {"type": "string"},
                "ci_high": {"type": "string"},
                "c_max": {"type": "string"},
                "exposure": {"type": "string"},
                "outcome": {"type": "string"},
                "mechanism_edges": {"type": "array", "items": {"type": "object"}},
                "conditioned_nodes": {"type": "array", "items": {"type": "string"}},
                "use_rust": {"type": "boolean"},
            },
            "required": ["point_rr", "ci_low", "ci_high"],
        },
    },
    {
        "name": "savi_evalue_seal_contract",
        "description": "Seal a Stage-1 Popperian TOST equivalence and Klein tripwire contract.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract": {"type": "object"},
                "min_tripwires": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["contract"],
        },
    },
    {
        "name": "savi_evalue_verify_tost_tripwire",
        "description": "Verify SHA-256 contract seal, strict rational TOST, and Schmitt tripwires.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract": {"type": "object"},
                "ci_low": {"type": "string"},
                "ci_high": {"type": "string"},
                "observations": {"type": "array", "items": {"type": "object"}},
                "expected_seal_sha256": {"type": "string"},
                "prior_latched": {"type": "boolean"},
                "nhst_p_value": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["contract", "ci_low", "ci_high"],
        },
    },
    {
        "name": "savi_evalue_audit_study_pipeline",
        "description": "Run unified GREEN (SAVI) + BLUE-1 (confound) + BLUE-2 (TOST) study audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "study": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["study"],
        },
    },
    {
        "name": "savi_evalue_doctor",
        "description": "Report Python and Pure Safe Rust worker health.",
        "inputSchema": {
            "type": "object",
            "properties": {"use_rust": {"type": "boolean"}},
        },
    },
]


def _compact_wire_payload(data: dict[str, Any]) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) <= MAX_WIRE_CHARS:
        return encoded
    trimmed = {
        "ok": data.get("ok"),
        "reason_code": data.get("reason_code"),
        "receipt_sha256": data.get("receipt_sha256"),
        "truncated": True,
        "verdict": data.get("verdict"),
    }
    return json.dumps(trimmed, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _tool_step_martingale(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return monitor_martingale(
        list(args["steps"]),
        alpha=args.get("alpha", "1/20"),
        support_min=args.get("support_min", "0/1"),
        support_max=args.get("support_max", "1/1"),
        null_mean=args.get("null_mean", "1/2"),
        stop_on_crossing=bool(args.get("stop_on_crossing", False)),
        committed_bets_sha256=args.get("committed_bets_sha256"),
        use_rust=use_rust,
    )


def _tool_ebh_fdr(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return ebh_fdr(
        list(args["e_values"]),
        alpha=args.get("alpha", "1/20"),
        use_rust=use_rust,
    )


def _tool_confound_bound(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return evaluate_confounding(
        args,
        c_max=args.get("c_max", "2/1"),
        exposure=str(args.get("exposure", "X")),
        outcome=str(args.get("outcome", "Y")),
        mechanism_edges=list(args.get("mechanism_edges", [])),
        conditioned_nodes=list(args.get("conditioned_nodes", [])),
        use_rust=use_rust,
    )


def _tool_seal_contract(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    src = args["contract"] if isinstance(args.get("contract"), dict) else args
    return seal_contract(
        dict(src),
        min_tripwires=int(args.get("min_tripwires", 1)),
        use_rust=use_rust,
    )


def _tool_verify_tripwire(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return verify_tost_tripwire(
        dict(args["contract"]),
        ci_low=args["ci_low"],
        ci_high=args["ci_high"],
        observations=list(args.get("observations", [])),
        expected_seal_sha256=args.get("expected_seal_sha256"),
        prior_latched=bool(args.get("prior_latched", False)),
        nhst_p_value=args.get("nhst_p_value"),
        use_rust=use_rust,
    )


def _tool_audit_pipeline(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    study_obj = args["study"] if isinstance(args.get("study"), dict) else args
    return audit_study(dict(study_obj), use_rust=use_rust)


def _tool_doctor(_args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return run_doctor(use_rust=use_rust)


_TOOL_HANDLERS = {
    "savi_evalue_step_martingale": _tool_step_martingale,
    "savi_evalue_ebh_fdr": _tool_ebh_fdr,
    "savi_evalue_confound_bound": _tool_confound_bound,
    "savi_evalue_seal_contract": _tool_seal_contract,
    "savi_evalue_verify_tost_tripwire": _tool_verify_tripwire,
    "savi_evalue_audit_study_pipeline": _tool_audit_pipeline,
    "savi_evalue_doctor": _tool_doctor,
}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    handler = _TOOL_HANDLERS.get(name)
    if handler is None:
        raise ValueError(f"Unknown tool: {name}")
    return handler(args, bool(args.get("use_rust", True)))


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "capabilities": {"tools": {}},
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "savi-evalue", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = str(params.get("name", ""))
        tool_args = dict(params.get("arguments") or {})
        try:
            res = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"text": _compact_wire_payload(res), "type": "text"}]},
            }
        except (ValueError, KeyError, FileNotFoundError) as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _invoke_self_test_tool(req_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    resp = handle_request(
        {
            "id": req_id,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"arguments": arguments, "name": name},
        }
    )
    text = str(resp["result"]["content"][0]["text"])
    if len(text) > MAX_WIRE_CHARS:
        raise ValueError(f"WIRE_CAP_EXCEEDED in {name}: {len(text)}")
    parsed: dict[str, Any] = json.loads(text)
    return parsed


def _self_test_Fixtures(sealed_contract: dict[str, Any]) -> dict[str, Any]:
    conf = {
        "c_max": "2/1",
        "ci_high": "4/1",
        "ci_low": "9/5",
        "exposure": "X",
        "mechanism_edges": [{"dst": "M", "src": "X"}, {"dst": "Y", "src": "M"}],
        "outcome": "Y",
        "point_rr": "5/2",
    }
    trip = {
        "ci_high": "1/200",
        "ci_low": "-1/200",
        "contract": sealed_contract,
        "observations": [{"metrics": {"err": "1/100"}, "tick": 1}],
    }
    mart = {"alpha": "1/20", "steps": [{"e_value": "5/1"}, {"e_value": "4/1"}]}
    return {
        "confounding": conf,
        "martingale": mart,
        "study_id": "self-test-study",
        "tripwire": trip,
    }


def _self_test_contract_spec() -> dict[str, Any]:
    tw = {
        "direction": "upper",
        "id": "KILL-1",
        "metric": "err",
        "reset_bound": "3/100",
        "trip_bound": "5/100",
    }
    return {
        "contract_id": "self-test-01",
        "falsifier_predicate": "abs(delta) >= 1/100 or err >= 5/100",
        "observable_metric": "latency_delta",
        "sesoi_delta": "1/100",
        "tripwires": [tw],
    }


def run_self_test() -> int:
    """Verify initialize, tools/list, and all 7 MCP tools within <= 8,000 chars."""
    init_r = handle_request({"id": 1, "jsonrpc": "2.0", "method": "initialize"})
    tools = handle_request({"id": 2, "jsonrpc": "2.0", "method": "tools/list"})["result"]["tools"]
    r_doc = _invoke_self_test_tool(3, "savi_evalue_doctor", {})
    r_seal = _invoke_self_test_tool(
        4, "savi_evalue_seal_contract", {"contract": _self_test_contract_spec()}
    )
    study = _self_test_Fixtures(r_seal["contract"])
    r_mm = _invoke_self_test_tool(5, "savi_evalue_step_martingale", study["martingale"])
    r_ebh = _invoke_self_test_tool(
        6, "savi_evalue_ebh_fdr", {"alpha": "1/20", "e_values": ["45/1", "1/2"]}
    )
    r_cb = _invoke_self_test_tool(7, "savi_evalue_confound_bound", study["confounding"])
    r_vt = _invoke_self_test_tool(8, "savi_evalue_verify_tost_tripwire", study["tripwire"])
    r_pipe = _invoke_self_test_tool(9, "savi_evalue_audit_study_pipeline", {"study": study})
    verdicts = (
        r_mm["verdict"],
        r_ebh["verdict"],
        r_cb["verdict"],
        r_vt["verdict"],
        r_pipe["verdict"],
    )
    ok = (
        init_r["result"]["serverInfo"]["name"] == "savi-evalue"
        and len(tools) == 7
        and r_doc["ok"] is True
        and all(v == "WHITE" for v in verdicts)
    )
    print(json.dumps({"ok": ok, "tools_verified": len(tools)}, sort_keys=True))
    return 0 if ok else 1


def serve_stdio() -> int:
    """Read newline-delimited JSON-RPC 2.0 requests from stdin with 4 MiB guard."""
    while True:
        raw_line = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIN_BYTES:
            while not raw_line.endswith(b"\n"):
                chunk = sys.stdin.buffer.readline(65536)
                if not chunk:
                    break
                raw_line = chunk
            err = {"error": {"code": -32001, "message": "TOO_LARGE"}, "id": None, "jsonrpc": "2.0"}
            sys.stdout.write(json.dumps(err, sort_keys=True) + "\n")
            sys.stdout.flush()
            continue
        try:
            stripped = sanitize_text_fail_closed(
                raw_line.decode("utf-8"), label="mcp_stdin"
            ).strip()
            if not stripped:
                continue
            resp = handle_request(json.loads(stripped))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            resp = {"error": {"code": -32700, "message": str(exc)}, "id": None, "jsonrpc": "2.0"}
        sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for savi-evalue-mcp."""
    parser = argparse.ArgumentParser(prog="savi-evalue-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
