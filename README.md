# savi-evalue

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## About

Zero-dependency Python and Pure Safe Rust exact-rational scientific inference engine: anytime-valid Ville supermartingale & e-BH monitor, VanderWeele-Ding confounding E-value + mechanistic gate, and Popperian TOST kill-tripwire compiler.

- **Exact Arithmetic**: `savi-evalue` computes every statistical bound with reduced rationals (`fractions.Fraction` and Rust `i128`) and integer floor square roots. It rejects IEEE-754 floats at the boundary.
- **Three Inference Planes**:
  - **GREEN** (`savi_evalue.ville_savi`): Ville supermartingale monitor ($M_t = \prod E_i \ge 1/\alpha$) with predictable filtration checks and Wang-Ramdas `e-BH` false-discovery control.
  - **BLUE-1** (`savi_evalue.confound_bound`): VanderWeele-Ding unmeasured-confounding floor `E-value` prover with protective risk-ratio inversion and Russo-Williamson mechanistic DAG validation.
  - **BLUE-2** (`savi_evalue.falsify_tripwire`): Stage-1 SHA-256 pre-data contract compiler enforcing strict rational TOST equivalence and Gary Klein absorbing Schmitt-latch kill tripwires.
- **Topics**: `ab-testing`, `anytime-valid-inference`, `causal-inference`, `e-values`, `equivalence-testing`, `falsifiability`, `martingale`, `mcp`, `model-context-protocol`, `python`, `rust`, `sequential-testing`, `zero-dependency`.

## The Epistemic Problem

Continuous A/B experiments, clinical rollouts, and observational audits routinely fail through three statistical errors. First, repeated peeking invalidates fixed-horizon p-values while floating-point trackers drift near `1/alpha`. Second, analysts confuse large-sample sequential `e-values` with immunity to unmeasured confounding (`E-values`). Third, teams misread `p > 0.05` as proof of equivalence and shift margins after observing noisy intervals.

```text
  [Sequential Stream] ----> [GREEN: Ville SAVI + e-BH] ----+
  [Observational RR + DAG]-> [BLUE-1: VanderWeele + RWT] ---+--> [WHITE / BLACK + SHA-256 Receipt]
  [Sealed Stage-1 Contract]-> [BLUE-2: TOST + Klein Latch] --+
```

`savi-evalue` blocks all three failure modes with disjoint domain types, exact rational comparison, and cryptographic pre-data seals.

## Quickstart

### Python API and Contract Decorators

```python
from savi_evalue import (
    CausalRiskRatio,
    evaluate_confounding,
    invariant_contract,
    monitor_martingale,
    rule_contract,
    seal_bet_tape,
    seal_contract,
    verify_tost_tripwire,
)


@rule_contract(fdr_method="e_bh_arbitrary_dependence", min_klein_tripwires=3)
@invariant_contract("forall t: E_t >= 0", alpha="1/20", arithmetic="exact_rational")
def run_canary_gate() -> dict[str, object]:
    tape_sha = seal_bet_tape(["1/2", "1/2"])
    savi = monitor_martingale(
        [{"bet_fraction": "1/2", "outcome": "1/1"}, {"bet_fraction": "1/2", "outcome": "1/1"}],
        alpha="1/20",
        committed_bets_sha256=tape_sha,
    )
    causal = evaluate_confounding(
        CausalRiskRatio("5/2", "9/5", "4/1"),
        c_max="2/1",
        exposure="X",
        outcome="Y",
        mechanism_edges=[("X", "M"), ("M", "Y")],
    )
    sealed = seal_contract(
        contract_id="canary-v1",
        observable_metric="latency_delta",
        falsifier_predicate="abs(latency_delta) >= 1/100 or err >= 5/100",
        sesoi_delta="1/100",
        tripwires=[{"id": "K1", "metric": "err", "direction": "upper", "trip_bound": "5/100"}],
    )["contract"]
    tost = verify_tost_tripwire(sealed, ci_low="-1/200", ci_high="1/200")
    return {"savi": savi["verdict"], "causal": causal["verdict"], "tost": tost["verdict"]}
```

### CLI Commands

```bash
# Monitor a sequential Ville supermartingale stream
savi-evalue monitor-martingale study_stream.json --json

# Run Wang-Ramdas e-BH false-discovery control under arbitrary dependence
savi-evalue ebh-fdr hypotheses.json --json

# Prove VanderWeele-Ding floor E-value and Russo-Williamson mechanistic pathway
savi-evalue prove-confounding observational.json --json

# Seal a pre-data Popperian TOST and Gary Klein kill-tripwire contract
savi-evalue seal-contract stage1.json --output sealed_contract.json --json

# Verify post-data TOST containment and absorbing Schmitt kill tripwires
savi-evalue verify-tripwire postdata.json --contract sealed_contract.json --json

# Run unified GREEN + BLUE-1 + BLUE-2 study audit and emit SVG certificate
savi-evalue audit-study full_study.json --format svg

# Check Python runtime and Pure Safe Rust worker health
savi-evalue doctor --json

# Run Stdio MCP server self-test across all 7 tools
savi-evalue-mcp --self-test
```

## Installation

Build the Pure Safe Rust worker and install the zero-dependency Python package:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/savi-evalue-worker src/savi_evalue/_bin/savi-evalue-worker
chmod +x src/savi_evalue/_bin/savi-evalue-worker
```

Install optional development and verification tools:

```bash
pip install -e ".[dev]"
```

## CLI and Stdio MCP Reference

### CLI Subcommands (`savi-evalue`)

| Subcommand | Plane | Purpose |
| :--- | :--- | :--- |
| `monitor-martingale` | GREEN | Evaluate exact-rational Ville supermartingale wealth and shortfall |
| `ebh-fdr` | GREEN | Run Wang-Ramdas `e-BH` multiple testing under arbitrary dependence |
| `prove-confounding` | BLUE-1 | Certify floor VanderWeele-Ding `E-value` and mechanistic DAG pathway |
| `seal-contract` | BLUE-2 | Seal Stage-1 TOST equivalence and Klein tripwires with SHA-256 |
| `verify-tripwire` | BLUE-2 | Verify Stage-1 seal, strict TOST bounds, and absorbing Schmitt latch |
| `audit-study` | Unified | Chain all active inference planes and render monochrome certificates |
| `doctor` | Ops | Report Python version and Pure Safe Rust worker status |

### Stdio MCP Tools (`savi-evalue-mcp`)

| Tool Name | Purpose |
| :--- | :--- |
| `savi_evalue_step_martingale` | Step exact-rational Ville supermartingale with filtration guards |
| `savi_evalue_ebh_fdr` | Run Wang-Ramdas `e-BH` controller and Vovk-Wang arithmetic e-merger |
| `savi_evalue_confound_bound` | Compute floor VanderWeele-Ding `E-value` and mechanistic DAG audit |
| `savi_evalue_seal_contract` | Mint Stage-1 SHA-256 Popperian TOST and Klein tripwire contract |
| `savi_evalue_verify_tost_tripwire` | Verify Stage-1 seal, strict rational TOST, and Schmitt kill latch |
| `savi_evalue_audit_study_pipeline` | Execute unified GREEN + BLUE-1 + BLUE-2 scientific study audit |
| `savi_evalue_doctor` | Verify Python and Pure Safe Rust worker health |

## Competitive Comparison Matrix

| Capability | `savi-evalue` | `safestats` (R) | `confseq` | `EValue` (R) | `TOSTER` (R) | `statsmodels` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Exact rational Ville supermartingale | Yes (`Fraction` / `i128`) | Float64 R | Float64 C++/Py | No | No | No |
| Wang-Ramdas `e-BH` FDR controller | Yes (exact rational) | No | No | No | No | Classic BH only |
| Integer `isqrt` floor VanderWeele `E-value` | Yes (certified lower bound) | No | No | Float64 R | No | No |
| Russo-Williamson mechanistic DAG gate | Yes | No | No | No | No | No |
| Homonym barrier (`SaviE` vs `CausalE`) | Yes (`HomonymTypeError`) | No | No | No | No | No |
| SHA-256 TOST + absorbing Schmitt tripwires | Yes | No | No | No | Unsealed float TOST | Unsealed float TOST |
| Zero Python deps + `#![forbid(unsafe_code)]` | Yes + 7-tool MCP | R runtime | NumPy / C++ | R runtime | R runtime | NumPy / SciPy |

## When Not to Use `savi-evalue`

- **Continuous heavy-tailed parametric estimation**: `savi-evalue` targets bounded-support betting martingales and exact rational e-factors. Use `confseq` or `safestats` for sub-Gaussian or Cox proportional-hazards models.
- **Graphical `do`-calculus backdoor adjustment**: `confound_bound` quantifies sensitivity to unmeasured confounders and checks mechanistic pathways. Use a dedicated structural causal graph solver for full `do`-calculus identification.
- **Exploratory visualization notebooks**: `report.py` renders deterministic `#000000` and `#FFFFFF` certificates for CI gates and audit ledgers rather than interactive charts.

## Architecture and Verification

- [Architecture](docs/ARCHITECTURE.md): system topology, exact rational formulas, wire limits, Python/Rust parity, and 9-mode AIAG-VDA FMEA table.
- [Competitive Research](docs/COMPETITIVE_RESEARCH.md): literature foundations, competitor benchmarks, 10-row capability matrix, and adoption guide.

Run the full verification suite:

```bash
cargo test --manifest-path rust/Cargo.toml
PYTHONPATH=src pytest -W error -q
```

## License

Apache-2.0
