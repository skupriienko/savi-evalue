# Competitive Research: Exact-Rational Scientific Inference

## 1. Scientific Foundations

`savi-evalue` builds on nine peer-reviewed results in sequential probability, causal sensitivity, and falsificationist epistemology:

1. **Ville (1939)**: Any non-negative supermartingale $M_t$ with $M_0 = 1$ satisfies $\mathbb{P}_{H_0}(\exists t \ge 1 : M_t \ge 1/\alpha) \le \alpha$.
2. **Shafer (2021)**, *Testing by Betting* (*JRSS-A*): Models sequential hypothesis testing as predictable capital growth against a null forecaster.
3. **Vovk & Wang (2021)**, *E-values: Calibration, Combination, and Applications* (*Annals of Statistics*): Proves arithmetic-mean e-merging under arbitrary dependence.
4. **Wang & Ramdas (2022)**, *False Discovery Rate Control with E-values* (*JRSS-B*): Establishes finite-sample FDR control for `e-BH`.
5. **Grunwald, de Heide, & Koolen (2024)**, *Safe Testing* (*JRSS-B*): Formalizes safe anytime-valid inference (SAVI) under optional continuation.
6. **VanderWeele & Ding (2017)**, *Introducing the E-Value* (*Annals of Internal Medicine*): Derives $E = \text{RR} + \sqrt{\text{RR}(\text{RR} - 1)}$ for unmeasured confounding.
7. **Russo & Williamson (2007)**, *Interpreting Causality in the Health Sciences*: Requires both probabilistic difference-making and mechanistic pathway evidence.
8. **Lakens (2017)**, *Equivalence Tests* (*SPPS*): Formalizes Two One-Sided Tests (TOST) over pre-committed margins $[-\Delta, +\Delta]$.
9. **Klein (2007)**, *Performing a Project Premortem* (*Harvard Business Review*): Defines pre-committed kill tripwires prior to launch.

## 2. Competitor Profiles

- **`safestats` (R)**: Reference R package for safe t-tests, proportion tests, and logrank survival tests. Relies on IEEE-754 doubles and R runtime dependencies.
- **`confseq` (Python / C++)**: High-speed time-uniform confidence sequences from Howard, Ramdas, McAuliffe, and Sekhon. Targets continuous floating-point sequences without confounding E-values or sealed TOST contracts.
- **`EValue` (R)**: Reference R package for VanderWeele and Mathur sensitivity formulas across risk, odds, and hazard ratios. Uses floating-point square roots and omits sequential martingales or mechanistic DAG checks.
- **`TOSTER` (R)**: Standard R toolkit for Lakens equivalence testing and power calculations. Evaluates post-data floating-point intervals without Stage-1 SHA-256 tamper seals or Schmitt kill tripwires.
- **`statsmodels` (Python)**: Broad frequentist Python library offering classic Benjamini-Hochberg FDR and float TOST routines, requiring NumPy and SciPy.

## 3. Ten-Dimension Capability Matrix

| Dimension | `savi-evalue` | `safestats` | `confseq` | `EValue` | `TOSTER` | `statsmodels` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Zero IEEE-754 float drift | Yes (`Fraction` / `i128`) | No | No | No | No | No |
| Predictable filtration tamper check | Yes (SHA-256 bet tape) | No | No | N/A | N/A | N/A |
| Arbitrary-dependence `e-BH` FDR | Yes | No | No | No | No | No |
| Certified floor `isqrt` causal `E-value` | Yes | No | No | Float64 | No | No |
| Russo-Williamson mechanistic DAG gate | Yes | No | No | No | No | No |
| Homonym type barrier (`SaviE` vs `CausalE`) | Yes | No | No | No | No | No |
| Stage-1 SHA-256 sealed TOST contract | Yes | No | No | No | No | No |
| Absorbing Schmitt pre-mortem latch | Yes | No | No | No | No | No |
| Zero third-party Python dependencies | Yes | R deps | C++ / NumPy | R deps | R deps | NumPy / SciPy |
| Built-in 7-tool Stdio MCP server | Yes | No | No | No | No | No |

## 4. When Competitors Excel

- **Choose `safestats`** when clinical survival trials require parametric priors for Cox models or 2x2 contingency tables in R.
- **Choose `confseq`** when tracking continuous sub-Gaussian confidence sequences across millions of float metrics in NumPy arrays.
- **Choose `EValue` (R)** when converting common-outcome odds ratios or Cohen's $d$ into approximate sensitivity curves inside R scripts.
- **Choose `TOSTER`** when computing fixed-horizon frequentist sample-size power curves for laboratory equivalence studies.

## 5. Epistemic Threat Coverage

| Threat Vector | Covered? | Enforcement Mechanism |
| :--- | :--- | :--- |
| Optional-stopping Type-I inflation | Yes | Ville supermartingale threshold $M_t \ge 1/\alpha$ |
| Post-outcome hindsight bet tuning | Yes | Pre-committed SHA-256 bet tape + causal-prefix schedule check |
| Confusing SAVI `e-values` with causal `E-values` | Yes | `HomonymTypeError` across typed wrappers and JSON tags |
| Float `sqrt` rounding a borderline confounder bound upward | Yes | `u128` / `math.isqrt` floor proof $k^2 \le N < (k+1)^2$ |
| Claiming causality without a mechanistic pathway | Yes | Kahn acyclicity + collider-free BFS pathway check |
| Claiming equivalence from an underpowered $p > 0.05$ test | Yes | Strict rational containment $-\Delta < \text{CI}_{\text{low}} \le \text{CI}_{\text{high}} < +\Delta$ |
| Shifting `sesoi_delta` after viewing post-data noise | Yes | Constant-time Stage-1 `seal_sha256` verification |
| Un-halting a canary after a temporary metric recovery | Yes | Monotonic absorbing Schmitt latch (`BLACK_TRIPWIRE_HALT`) |
| Unicode BiDi or NUL payload injection | Yes | `sanitize_text_fail_closed()` pre-parse rejection |

## 6. Adoption Workflow

1. **Stage-1 Pre-Registration**: Run `savi-evalue seal-contract` in CI before launch, and commit `sealed_contract.json` alongside the bet-tape digest.
2. **Sequential Monitoring**: Feed outcomes to `savi-evalue monitor-martingale` or `savi_evalue_step_martingale` at any stopping time without inflating Type-I error.
3. **Observational Triangulation**: Gate observational risk ratios through `savi-evalue prove-confounding` to enforce both confounding floors and mechanistic pathways.
4. **Unified Study Certificate**: Run `savi-evalue audit-study --format svg` to archive a monochrome `#000000`/`#FFFFFF` certificate with `receipt_sha256`.
