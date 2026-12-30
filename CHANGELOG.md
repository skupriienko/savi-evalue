# Changelog

All notable changes to this project appear in this file.

## [0.1.0] - 2026-12-29

### Added
- Exact-rational Ville supermartingale monitor (`savi_evalue.ville_savi`) with predictable filtration enforcement, pre-committed SHA-256 bet-tape checks, domain-support non-negativity barriers, conservative floor-dyadic overflow conservation, and Wang-Ramdas `e-BH` false-discovery-rate control.
- VanderWeele-Ding unmeasured-confounding sensitivity `E-value` prover (`savi_evalue.confound_bound`) using exact integer `isqrt` floor lower bounds, protective risk-ratio inversion, null-straddle checks, and Russo-Williamson mechanistic DAG validation.
- Popperian Stage-1 SHA-256 pre-data contract compiler (`savi_evalue.falsify_tripwire`) enforcing strict rational TOST equivalence (`-Delta < CI_low <= CI_high < +Delta`) and Gary Klein monotonic absorbing Schmitt-latch kill tripwires.
- Distinct typed wrappers (`SaviBettingEValue`, `CausalRiskRatio`, `VanderWeeleCausalEValue`) blocking SAVI `e-value` versus VanderWeele causal `E-value` homonym confusion fail-closed.
- Unified `audit-study` pipeline (`savi_evalue.pipeline`) and monochrome `#000000`/`#FFFFFF` ASCII, SVG, and HTML study certificate renderer (`savi_evalue.report`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) worker (`savi-evalue-worker`) with zero external crates and 1:1 Python `--no-rust` parity.
- `@invariant_contract` and `@rule_contract` decorators, 7-subcommand CLI (`savi-evalue`), and 7-tool Stdio JSON-RPC 2.0 MCP server (`savi-evalue-mcp`).
