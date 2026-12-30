# savi-evalue Architecture

`savi-evalue` (v0.1.0, Apache-2.0, Python `>=3.10`, zero runtime Python dependencies) unifies three exact-rational scientific inference gates. A Pure Safe Rust worker (`#![forbid(unsafe_code)]`, zero external crates) executes every mathematical check over bounded stdio JSON. A pure-Python `--no-rust` engine guarantees 1:1 canonical SHA-256 parity when the worker binary is absent.

## System Topology

```text
+-------------------------------------------------------------------------+
|                            Entry Surfaces                               |
|   CLI: savi-evalue (cli.py)      |   MCP: savi-evalue-mcp (stdio)       |
|   Decorators: @invariant_contract, @rule_contract (contracts.py)        |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|                  Boundary & Type Guard (contracts.py)                   |
|   MAX_STDIN_BYTES = 4,194,304 (4 MiB) | MAX_WIRE_CHARS = 8,000          |
|   Rejects BiDi controls, NUL bytes, IEEE-754 floats, & homonym mixes    |
+-------------------------------------------------------------------------+
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
        v                           v                           v
+-------------------+     +-------------------+     +---------------------+
| GREEN: ville_savi |     | BLUE-1: confound  |     | BLUE-2: tripwire    |
| - Ville wealth    |     | - Floor isqrt     |     | - Stage-1 SHA-256   |
| - Predictable bet |     |   VanderWeele E   |     | - Strict TOST (-D,D)|
| - Wang-Ramdas eBH |     | - RWT DAG pathway |     | - Absorbing Schmitt |
+-------------------+     +-------------------+     +---------------------+
        |                           |                           |
        +---------------------------+---------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|         Unified Audit & Monochrome Certificates (pipeline, report)      |
|   audit_study() + deterministic #000000/#FFFFFF ASCII, SVG, & HTML      |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|              Subprocess Bridge (rust_bridge.py <-> rust/)               |
|   savi-evalue-worker (#![forbid(unsafe_code)]) <-> Python 1:1 fallback  |
+-------------------------------------------------------------------------+
```

## Module Breakdown

### 1. Boundary Contracts and Homonym Barriers (`contracts.py`)
- Defines `MAX_STDIN_BYTES = 4_194_304` (4 MiB), `MAX_WIRE_CHARS = 8_000`, and `MAX_STREAM_STEPS = 100_000`.
- `sanitize_text_fail_closed()` blocks NUL bytes and Unicode BiDi overrides (`0x202A..0x202E`, `0x2066..0x2069`) before parsing.
- `parse_rational()` accepts `Fraction`, `int`, `"p/q"`, and decimal strings while rejecting `float` with `IEEE754_FLOAT_REJECTED`.
- Typed domain wrappers (`SaviBettingEValue`, `CausalRiskRatio`, `VanderWeeleCausalEValue`) enforce strict domain separation.
- Passing a sequential SAVI `e-value` into the VanderWeele causal `E-value` gate raises `HomonymTypeError` immediately.

### 2. GREEN Plane: Ville Supermartingale and `e-BH` (`ville_savi.py`, `rust/src/ville.rs`)
- **Ville Supermartingale**: Tracks $M_t = \prod_{i=1}^t E_i$ starting at $M_0 = 1/1$.
- Under bounded support $[a, b]$ with null mean $\mu_0 \in (a, b)$, step $i$ computes $E_i = 1 + \lambda_i (X_i - \mu_0)$.
- **Predictable Filtration Guard**: Verifies $\lambda_i \in \mathcal{F}_{i-1}$ via pre-outcome flags, SHA-256 bet tapes, and causal-prefix checks.
- Any post-outcome bet mutation triggers `BLACK_HINDSIGHT_LEAK` with an exact violation witness.
- **Support Non-Negativity**: Checks both endpoints $1 + \lambda_i (a - \mu_0) \ge 0$ and $1 + \lambda_i (b - \mu_0) \ge 0$ pre-step.
- Any bankruptcy-capable bet triggers `BLACK_NEGATIVE_WEALTH_BET` even when realized $X_i$ appears favorable.
- **Conservative Floor Conservation**: Cross-GCD reduction preserves exact rationals while components stay within `COMPRESS_BOUND = 2^40 - 1`.
- When prime denominators exceed `2^40 - 1`, 36-bit binary long division produces $M'_t = \lfloor M_t \cdot 2^{36} \rfloor / 2^{36} \le M_t$.
- This floor projection preserves $\mathbb{E}_{H_0}[M'_t] \le 1$ across multi-thousand-step streams without `i128` overflow.
- **Wang-Ramdas `e-BH`**: Sorts $E_{(1)} \ge \dots \ge E_{(K)}$ and finds the largest $k$ with $k \cdot \alpha \cdot E_{(k)} \ge K$.

### 3. BLUE-1 Plane: VanderWeele-Ding Floor `E-value` and Mechanistic Gate (`confound_bound.py`, `rust/src/confound.rs`)
- **Null-Straddle and Protective Inversion**: Intervals with $\text{CI}_{\text{low}} \le 1 \le \text{CI}_{\text{high}}$ yield E-value `1/1` (`BLACK_NULL_STRADDLED_CI`).
- For protective risk ratios ($\text{RR} < 1$), the prover inverts the upper confidence limit $\text{CI}^* = 1 / \text{CI}_{\text{high}}$.
- **Integer `isqrt` Floor Certificate**: For reduced $r = p/q \ge 1$, the solver scales $N = p(p - q) S^2$ in `u128`.
- It computes $k = \lfloor \sqrt{N} \rfloor$ with $k^2 \le N < (k + 1)^2$ and sets $E_{\text{floor}} = \frac{p S + k}{q S}$.
- This certified rational lower bound never overstates $r + \sqrt{r(r - 1)}$.
- **Russo-Williamson Gate**: Requires both $E_{\text{floor}}(\text{CI}^*) \ge C_{\max}$ and a collider-free acyclic pathway $X \to \dots \to Y$.

### 4. BLUE-2 Plane: Popperian TOST and Absorbing Schmitt Tripwires (`falsify_tripwire.py`, `rust/src/tripwire.rs`)
- **Stage-1 Pre-Data Sealing**: Serializes `contract_id`, `observable_metric`, `falsifier_predicate`, `sesoi_delta`, and tripwires into canonical JSON.
- `seal_contract()` computes `seal_sha256` before any outcome ingestion begins.
- **Tamper Detection**: Verifies `seal_sha256` in constant time prior to evaluating post-data intervals.
- Any post-hoc `sesoi_delta` edit triggers `BLACK_POST_HOC_TAMPER` immediately.
- **Strict Rational TOST**: Evaluates $-\Delta < \text{CI}_{\text{low}} \le \text{CI}_{\text{high}} < +\Delta$ using exact rational comparisons.
- **Monotonic Absorbing Schmitt Latch**: Hysteresis bands `[reset_bound, trip_bound)` damp warning chatter, while `trip_bound` latches permanently to `BLACK_TRIPWIRE_HALT`.

## AIAG-VDA FMEA Poka-Yoke Matrix

| Mode ID | Failure Mode | Mitigation | Poka-Yoke Verification Test |
| :--- | :--- | :--- | :--- |
| `FMEA-VS-01` | Hindsight betting leak ($\lambda_t$ tuned after observing $X_t$) | Pre-committed SHA-256 bet tape and causal-prefix check | `tests/test_poka_yoke.py::test_poka_yoke_fmea_350_01_hindsight_bet_rejected` |
| `FMEA-VS-02` | `i128` denominator overflow on `> 1,000` sequential steps | Cross-GCD reduction + 36-bit conservative floor compression | `tests/test_poka_yoke.py::test_poka_yoke_fmea_350_02_long_stream_exact_gcd_and_floor_conservation` |
| `FMEA-VS-03` | Betting fraction permits negative wealth $E_t < 0$ on $[a, b]$ | Pre-step endpoint check at both `support_min` and `support_max` | `tests/test_poka_yoke.py::test_poka_yoke_fmea_350_03_negative_wealth_bet_blocked` |
| `FMEA-CB-01` | SAVI sequential `e-value` passed into causal `E-value` gate | Disjoint domain tags raising fail-closed `HomonymTypeError` | `tests/test_poka_yoke.py::test_poka_yoke_fmea_351_01_savi_vs_vanderweele_homonym_type_barrier` |
| `FMEA-CB-02` | Protective $\text{RR} < 1$ inverted on lower bound or straddling `1` | Null-straddle check (`1/1`) and exact upper-limit inversion `1/UL` | `tests/test_poka_yoke.py::test_poka_yoke_fmea_351_02_protective_rr_inversion_and_null_straddle` |
| `FMEA-CB-03` | IEEE-754 `sqrt` rounds borderline `E-value` upward past $C_{\max}$ | Integer `isqrt` floor certificate $k^2 \le N < (k+1)^2$ | `tests/test_poka_yoke.py::test_poka_yoke_fmea_351_03_isqrt_floor_never_overstates_threshold` |
| `FMEA-FT-01` | Post-hoc mutation of `sesoi_delta` after wide interval | Constant-time Stage-1 SHA-256 verification (`BLACK_POST_HOC_TAMPER`) | `tests/test_poka_yoke.py::test_poka_yoke_fmea_352_01_post_hoc_sesoi_mutation_rejected` |
| `FMEA-FT-02` | Weak boundary equality $\text{CI}_{\text{low}} = -\Delta$ accepted | Strict rational inequality $-\Delta < \text{CI}_{\text{low}} \le \text{CI}_{\text{high}} < +\Delta$ | `tests/test_poka_yoke.py::test_poka_yoke_fmea_352_02_strict_rational_tost_boundary_inequality` |
| `FMEA-FT-03` | Chattering metric un-halts a tripped pre-mortem kill criterion | Monotonic absorbing Schmitt latch (`BLACK_TRIPWIRE_HALT`) | `tests/test_poka_yoke.py::test_poka_yoke_fmea_352_03_absorbing_schmitt_latch_no_unhalt` |
