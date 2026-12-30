"""Tier-2 Integration tests covering pipeline, all 7 CLI subcommands, and all 7 MCP tools."""

from __future__ import annotations

import json
from pathlib import Path

from savi_evalue.cli import main as cli_main
from savi_evalue.falsify_tripwire import seal_contract
from savi_evalue.mcp_server import TOOLS, handle_request, run_self_test
from savi_evalue.pipeline import audit_study


def _build_full_study_fixture() -> dict[str, object]:
    sealed = seal_contract(
        contract_id="study-2026-canary",
        observable_metric="p99_latency_delta",
        falsifier_predicate="abs(p99_latency_delta) >= 1/100 or err_rate >= 5/1000",
        sesoi_delta="1/100",
        tripwires=[
            {
                "direction": "upper",
                "id": "KILL-ERR",
                "metric": "err_rate",
                "reset_bound": "3/1000",
                "trip_bound": "5/1000",
            },
            {
                "direction": "upper",
                "id": "KILL-MEM",
                "metric": "oom_rate",
                "reset_bound": "1/10000",
                "trip_bound": "5/10000",
            },
            {
                "direction": "lower",
                "id": "KILL-RET",
                "metric": "retention_ratio",
                "reset_bound": "99/100",
                "trip_bound": "98/100",
            },
        ],
        min_tripwires=3,
    )["contract"]

    return {
        "confounding": {
            "c_max": "2/1",
            "ci_high": "4/1",
            "ci_low": "9/5",
            "conditioned_nodes": [],
            "exposure": "treatment",
            "mechanism_edges": [
                {"dst": "cache_hit_pathway", "src": "treatment"},
                {"dst": "throughput_gain", "src": "cache_hit_pathway"},
            ],
            "outcome": "throughput_gain",
            "point_rr": "5/2",
        },
        "ebh": {
            "alpha": "1/20",
            "e_values": ["45/1", "60/1"],
        },
        "martingale": {
            "alpha": "1/20",
            "steps": [{"e_value": "5/1"}, {"e_value": "5/1"}],
        },
        "study_id": "study-2026-canary",
        "tripwire": {
            "ci_high": "1/250",
            "ci_low": "-1/250",
            "contract": sealed,
            "observations": [
                {
                    "metrics": {
                        "err_rate": "1/1000",
                        "oom_rate": "0/1",
                        "retention_ratio": "1/1",
                    },
                    "tick": 1,
                }
            ],
        },
    }


def test_unified_audit_study_rust_and_python_parity() -> None:
    study = _build_full_study_fixture()
    res_rust = audit_study(study, use_rust=True)
    res_py = audit_study(study, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["evaluated_planes"] == [
        "confound_bound",
        "ebh_fdr",
        "falsify_tripwire",
        "ville_savi",
    ]


def test_unified_audit_study_propagates_plane_failure() -> None:
    study = _build_full_study_fixture()
    # Break the confounding plane by emptying mechanism_edges
    conf = dict(study["confounding"])  # type: ignore[arg-type]
    conf["mechanism_edges"] = []
    study["confounding"] = conf

    res = audit_study(study, use_rust=True)
    assert res["verdict"] == "BLACK"
    assert res["failed_planes"] == ["confound_bound"]


def test_cli_all_seven_subcommands_rust_and_no_rust(tmp_path: Path, capsys: object) -> None:
    import _pytest.capture

    cap = capsys  # type: ignore[assignment]
    assert isinstance(cap, _pytest.capture.CaptureFixture)

    # 1. doctor
    assert cli_main(["doctor", "--json"]) == 0
    doc_r = json.loads(cap.readouterr().out)
    assert doc_r["ok"] is True and doc_r["rust_worker_healthy"] is True

    assert cli_main(["doctor", "--json", "--no-rust"]) == 0
    doc_py = json.loads(cap.readouterr().out)
    assert doc_py["backend_active"] == "python"

    # 2. monitor-martingale
    mm_file = tmp_path / "mm.json"
    mm_file.write_text(json.dumps({"alpha": "1/20", "steps": [{"e_value": "25/1"}]}))
    assert cli_main(["monitor-martingale", str(mm_file), "--json"]) == 0
    mm_r = json.loads(cap.readouterr().out)
    assert cli_main(["monitor-martingale", str(mm_file), "--json", "--no-rust"]) == 0
    mm_p = json.loads(cap.readouterr().out)
    assert mm_r == mm_p and mm_r["verdict"] == "WHITE"

    # 3. ebh-fdr
    ebh_file = tmp_path / "ebh.json"
    ebh_file.write_text(json.dumps({"alpha": "1/20", "e_values": ["45/1", "1/2"]}))
    assert cli_main(["ebh-fdr", str(ebh_file), "--json"]) == 0
    ebh_r = json.loads(cap.readouterr().out)
    assert ebh_r["verdict"] == "WHITE"

    # 4. prove-confounding
    cb_file = tmp_path / "cb.json"
    cb_file.write_text(
        json.dumps(
            {
                "c_max": "2/1",
                "ci_high": "4/1",
                "ci_low": "9/5",
                "exposure": "X",
                "mechanism_edges": [{"dst": "M", "src": "X"}, {"dst": "Y", "src": "M"}],
                "outcome": "Y",
                "point_rr": "5/2",
            }
        )
    )
    assert cli_main(["prove-confounding", str(cb_file), "--json"]) == 0
    cb_r = json.loads(cap.readouterr().out)
    assert cb_r["verdict"] == "WHITE"

    # 5. seal-contract
    raw_c_file = tmp_path / "raw_contract.json"
    sealed_c_file = tmp_path / "sealed_contract.json"
    raw_c_file.write_text(
        json.dumps(
            {
                "contract_id": "cli-c1",
                "falsifier_predicate": "abs(d) >= 1/100 or err >= 5/100",
                "observable_metric": "d",
                "sesoi_delta": "1/100",
                "tripwires": [
                    {"direction": "upper", "id": "T1", "metric": "err", "trip_bound": "5/100"}
                ],
            }
        )
    )
    assert (
        cli_main(["seal-contract", str(raw_c_file), "--output", str(sealed_c_file), "--json"]) == 0
    )
    seal_r = json.loads(cap.readouterr().out)
    assert sealed_c_file.is_file()

    # 6. verify-tripwire
    vt_file = tmp_path / "vt.json"
    vt_file.write_text(
        json.dumps(
            {
                "ci_high": "1/200",
                "ci_low": "-1/200",
                "observations": [{"metrics": {"err": "1/100"}, "tick": 1}],
            }
        )
    )
    assert (
        cli_main(
            [
                "verify-tripwire",
                str(vt_file),
                "--contract",
                str(sealed_c_file),
                "--expected-seal",
                seal_r["seal_sha256"],
                "--json",
            ]
        )
        == 0
    )
    vt_r = json.loads(cap.readouterr().out)
    assert vt_r["verdict"] == "WHITE"

    # 7. audit-study (JSON + SVG format check)
    study_file = tmp_path / "study.json"
    study_file.write_text(json.dumps(_build_full_study_fixture()))
    assert cli_main(["audit-study", str(study_file), "--json"]) == 0
    as_r = json.loads(cap.readouterr().out)
    assert as_r["verdict"] == "WHITE"

    assert cli_main(["audit-study", str(study_file), "--format", "svg"]) == 0
    svg_text = cap.readouterr().out
    assert svg_text.startswith("<svg")


def test_mcp_self_test_and_seven_tool_catalog(capsys: object) -> None:
    assert len(TOOLS) == 7
    assert run_self_test() == 0

    unknown = handle_request(
        {
            "id": 99,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"arguments": {}, "name": "nonexistent_tool"},
        }
    )
    assert "error" in unknown
