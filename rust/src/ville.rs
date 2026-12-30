use std::collections::BTreeMap;

use crate::json_sha256::{ct_eq_str, get_bool, get_str, sha256_hex, JsonVal};
use crate::rational::Rat;

const MAX_STREAM_STEPS: usize = 100_000;

type StepReject = (String, JsonVal);
type EfactorStepOut = Result<Rat, StepReject>;
type BetStepOut = Result<(Rat, Rat), StepReject>;
type EbhCollectOut = Result<(Vec<(usize, Rat)>, Rat), JsonVal>;

struct MartingaleCfg {
    alpha: Rat,
    threshold: Rat,
    support_min: Rat,
    support_max: Rat,
    null_mean: Rat,
    stop_on_crossing: bool,
}

fn parse_rat_field(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Rat, String> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Rat::parse(s),
        Some(JsonVal::Num(n)) => Rat::new(*n, 1),
        _ => Err(format!("MISSING_OR_INVALID_RATIONAL: {key}")),
    }
}

fn scale_delta_bar(prior_count: usize, cum_dev: Rat, width: Rat) -> Result<Rat, String> {
    let n_rat = Rat::new(prior_count as i128, 1)?;
    let step1 = cum_dev.checked_div(n_rat)?.trunc_toward_zero_dyadic(24);
    Ok(step1.checked_div(width)?.trunc_toward_zero_dyadic(24))
}

fn directional_gap(cum_dev: Rat, s_min: Rat, s_max: Rat, mu_0: Rat) -> Result<Rat, String> {
    if cum_dev.num > 0 {
        mu_0.checked_sub(s_min)
    } else {
        s_max.checked_sub(mu_0)
    }
}

fn compute_causal_lambda(
    prior_count: usize,
    cum_dev: Rat,
    support_min: Rat,
    support_max: Rat,
    null_mean: Rat,
) -> Result<Rat, String> {
    if prior_count == 0 || cum_dev.num == 0 {
        return Ok(Rat::zero());
    }
    let width = support_max.checked_sub(support_min)?;
    let delta_bar = scale_delta_bar(prior_count, cum_dev, width)?;
    let gap = directional_gap(cum_dev, support_min, support_max, null_mean)?;
    let denom = Rat::new(2, 1)?.checked_mul(gap)?;
    Ok(delta_bar.checked_div(denom)?.trunc_toward_zero_dyadic(24))
}

fn make_savi_wealth_obj(w: Rat) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("kind".to_string(), JsonVal::Str("savi_betting_wealth".to_string()));
    m.insert("value".to_string(), JsonVal::Str(w.format_pq()));
    JsonVal::Obj(m)
}

#[allow(clippy::too_many_arguments)]
fn build_martingale_output(
    alpha: Rat,
    threshold: Rat,
    wealth: Rat,
    max_wealth: Rat,
    first_crossing: Option<usize>,
    floor_compressed: bool,
    steps_evaluated: usize,
    actual_bets_sha256: String,
    verdict: &str,
    reason_code: &str,
    shortfall: Rat,
    witness: JsonVal,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert("actual_bets_sha256".to_string(), JsonVal::Str(actual_bets_sha256));
    out.insert("alpha".to_string(), JsonVal::Str(alpha.format_pq()));
    out.insert("final_wealth".to_string(), make_savi_wealth_obj(wealth));
    let cross_val = first_crossing.map_or(JsonVal::Null, |idx| JsonVal::Num(idx as i128));
    out.insert("first_crossing_step".to_string(), cross_val);
    out.insert("floor_compressed".to_string(), JsonVal::Bool(floor_compressed));
    out.insert("max_wealth".to_string(), JsonVal::Str(max_wealth.format_pq()));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code.to_string()));
    out.insert("steps_evaluated".to_string(), JsonVal::Num(steps_evaluated as i128));
    out.insert("threshold".to_string(), JsonVal::Str(threshold.format_pq()));
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("violation_witness".to_string(), witness);
    out.insert("wealth_shortfall".to_string(), JsonVal::Str(shortfall.format_pq()));
    JsonVal::with_receipt(out)
}

fn check_savi_homonym(obj: &BTreeMap<String, JsonVal>) -> Result<(), String> {
    if matches!(
        get_str(obj, "kind"),
        Some("causal_risk_ratio" | "vanderweele_causal_evalue")
    ) {
        return Err("HOMONYM_TYPE_ERROR".to_string());
    }
    Ok(())
}

fn parse_martingale_cfg(obj: &BTreeMap<String, JsonVal>) -> Result<MartingaleCfg, String> {
    let alpha = parse_rat_field(obj, "alpha")?;
    if alpha <= Rat::zero() || alpha >= Rat::one() {
        return Err("INVALID_ALPHA_RANGE".to_string());
    }
    let threshold = Rat::one().checked_div(alpha)?;
    let (support_min, support_max, null_mean) = parse_support_triple(obj)?;
    Ok(MartingaleCfg {
        alpha,
        threshold,
        support_min,
        support_max,
        null_mean,
        stop_on_crossing: get_bool(obj, "stop_on_crossing", false),
    })
}

fn parse_support_triple(obj: &BTreeMap<String, JsonVal>) -> Result<(Rat, Rat, Rat), String> {
    let s_min = parse_rat_field(obj, "support_min")?;
    let s_max = parse_rat_field(obj, "support_max")?;
    let mu_0 = parse_rat_field(obj, "null_mean")?;
    if !(s_min < mu_0 && mu_0 < s_max) {
        return Err("INVALID_SUPPORT_OR_NULL_MEAN".to_string());
    }
    Ok((s_min, s_max, mu_0))
}

fn get_steps_slice(obj: &BTreeMap<String, JsonVal>) -> Result<&[JsonVal], String> {
    let Some(JsonVal::Arr(steps_arr)) = obj.get("steps") else {
        return Err("MISSING_STEPS_ARRAY".to_string());
    };
    if steps_arr.len() > MAX_STREAM_STEPS {
        return Err("STREAM_STEP_LIMIT_EXCEEDED".to_string());
    }
    Ok(steps_arr)
}

fn build_tape_mismatch(cfg: &MartingaleCfg, actual: String, committed: &str) -> Result<JsonVal, String> {
    let mut w = BTreeMap::new();
    w.insert("actual_bets_sha256".to_string(), JsonVal::Str(actual.clone()));
    w.insert("committed_bets_sha256".to_string(), JsonVal::Str(committed.to_string()));
    w.insert("kind".to_string(), JsonVal::Str("BET_TAPE_SHA256_MISMATCH".to_string()));
    Ok(build_martingale_output(
        cfg.alpha,
        cfg.threshold,
        Rat::one(),
        Rat::one(),
        None,
        false,
        0,
        actual,
        "BLACK",
        "BLACK_HINDSIGHT_LEAK",
        cfg.threshold.checked_sub(Rat::one())?,
        JsonVal::Obj(w),
    ))
}

pub fn handle_step_martingale(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    check_savi_homonym(obj)?;
    let cfg = parse_martingale_cfg(obj)?;
    let steps_arr = get_steps_slice(obj)?;
    let tape_strs = extract_declared_tape(steps_arr, &cfg)?;
    let tape_json = JsonVal::Arr(tape_strs.into_iter().map(JsonVal::Str).collect()).to_canonical();
    let actual_sha = sha256_hex(tape_json.as_bytes());

    if let Some(committed) = get_str(obj, "committed_bets_sha256") {
        if !committed.is_empty() && !ct_eq_str(committed, &actual_sha) {
            return build_tape_mismatch(&cfg, actual_sha, committed);
        }
    }
    run_martingale_loop(steps_arr, &cfg, actual_sha)
}

fn extract_one_tape_item(
    st: &BTreeMap<String, JsonVal>,
    cfg: &MartingaleCfg,
    prior_count: &mut usize,
    cum_dev: &mut Rat,
) -> Result<String, String> {
    if get_str(st, "mode").unwrap_or("bet") == "efactor" {
        return Ok(parse_rat_field(st, "e_value")?.format_pq());
    }
    let schedule = get_str(st, "schedule").unwrap_or("explicit");
    let lam = match st.get("bet_fraction") {
        Some(JsonVal::Null) | None if schedule == "causal_prefix" => compute_causal_lambda(
            *prior_count,
            *cum_dev,
            cfg.support_min,
            cfg.support_max,
            cfg.null_mean,
        )?,
        _ => parse_rat_field(st, "bet_fraction")?,
    };
    if schedule == "causal_prefix" {
        let dev = parse_rat_field(st, "outcome")?.checked_sub(cfg.null_mean)?;
        *cum_dev = cum_dev.add_trunc_dyadic(dev, 24);
        *prior_count += 1;
    }
    Ok(lam.format_pq())
}

fn extract_declared_tape(steps_arr: &[JsonVal], cfg: &MartingaleCfg) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(steps_arr.len());
    let mut cum_dev = Rat::zero();
    let mut prior_count = 0usize;
    for item in steps_arr {
        let JsonVal::Obj(st) = item else {
            return Err("STEP_MUST_BE_OBJECT".to_string());
        };
        out.push(extract_one_tape_item(st, cfg, &mut prior_count, &mut cum_dev)?);
    }
    Ok(out)
}

struct LoopState {
    wealth: Rat,
    max_wealth: Rat,
    first_crossing: Option<usize>,
    floor_compressed: bool,
    cum_dev: Rat,
    prior_count: usize,
    stopped: bool,
}

impl LoopState {
    fn new() -> Self {
        Self {
            wealth: Rat::one(),
            max_wealth: Rat::one(),
            first_crossing: None,
            floor_compressed: false,
            cum_dev: Rat::zero(),
            prior_count: 0,
            stopped: false,
        }
    }

    fn shortfall(&self, threshold: Rat) -> Result<Rat, String> {
        if self.wealth < threshold {
            threshold.checked_sub(self.wealth)
        } else {
            Ok(Rat::zero())
        }
    }

    fn apply_factor(&mut self, e_factor: Rat, idx: usize, cfg: &MartingaleCfg) -> Result<(), String> {
        let (next_w, comp) = self.wealth.mul_nonneg_floor_conserved(e_factor)?;
        self.wealth = next_w;
        self.floor_compressed = self.floor_compressed || comp;
        if self.wealth > self.max_wealth {
            self.max_wealth = self.wealth;
        }
        if self.first_crossing.is_none() && self.wealth >= cfg.threshold {
            self.first_crossing = Some(idx);
            self.stopped = cfg.stop_on_crossing;
        }
        Ok(())
    }
}

fn eval_single_step(
    st: &BTreeMap<String, JsonVal>,
    idx: usize,
    cfg: &MartingaleCfg,
    state: &mut LoopState,
) -> Result<EfactorStepOut, String> {
    if get_bool(st, "hindsight_flagged", false) {
        let mut w = BTreeMap::new();
        w.insert("kind".to_string(), JsonVal::Str("NON_PREDICTABLE_BET".to_string()));
        w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
        return Ok(Err(("BLACK_HINDSIGHT_LEAK".to_string(), JsonVal::Obj(w))));
    }
    if get_str(st, "mode").unwrap_or("bet") == "efactor" {
        return eval_efactor_step(st, idx, state.stopped);
    }
    match eval_bet_step(st, idx, state.prior_count, state.cum_dev, cfg, state.stopped)? {
        Ok((ev, outcome)) => {
            if get_str(st, "schedule").unwrap_or("explicit") == "causal_prefix" {
                let dev = outcome.checked_sub(cfg.null_mean)?;
                state.cum_dev = state.cum_dev.add_trunc_dyadic(dev, 24);
                state.prior_count += 1;
            }
            Ok(Ok(ev))
        }
        Err(rej) => Ok(Err(rej)),
    }
}

fn run_martingale_loop(
    steps_arr: &[JsonVal],
    cfg: &MartingaleCfg,
    actual_sha: String,
) -> Result<JsonVal, String> {
    let mut state = LoopState::new();
    for (i, item) in steps_arr.iter().enumerate() {
        let idx = i + 1;
        let JsonVal::Obj(st) = item else {
            return Err("STEP_MUST_BE_OBJECT".to_string());
        };
        match eval_single_step(st, idx, cfg, &mut state)? {
            Ok(e_factor) => state.apply_factor(e_factor, idx, cfg)?,
            Err((code, witness)) => {
                return Ok(build_martingale_output(
                    cfg.alpha,
                    cfg.threshold,
                    state.wealth,
                    state.max_wealth,
                    state.first_crossing,
                    state.floor_compressed,
                    idx - 1,
                    actual_sha,
                    "BLACK",
                    &code,
                    state.shortfall(cfg.threshold)?,
                    witness,
                ));
            }
        }
    }
    let hit = state.wealth >= cfg.threshold;
    let verdict = if hit { "WHITE" } else { "BLACK" };
    let reason = if hit { "WHITE_ANYTIME_VALID_REJECT" } else { "BLACK_WEALTH_SHORTFALL" };
    Ok(build_martingale_output(
        cfg.alpha,
        cfg.threshold,
        state.wealth,
        state.max_wealth,
        state.first_crossing,
        state.floor_compressed,
        steps_arr.len(),
        actual_sha,
        verdict,
        reason,
        state.shortfall(cfg.threshold)?,
        JsonVal::Null,
    ))
}

fn eval_efactor_step(
    st: &BTreeMap<String, JsonVal>,
    idx: usize,
    stopped: bool,
) -> Result<EfactorStepOut, String> {
    let ev = parse_rat_field(st, "e_value")?;
    if ev < Rat::zero() {
        let mut w = BTreeMap::new();
        w.insert("e_value".to_string(), JsonVal::Str(ev.format_pq()));
        w.insert("kind".to_string(), JsonVal::Str("NEGATIVE_EVALUE".to_string()));
        w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
        return Ok(Err(("BLACK_NEGATIVE_WEALTH_BET".to_string(), JsonVal::Obj(w))));
    }
    let null_exp = match st.get("null_expectation_upper") {
        Some(JsonVal::Null) | None => Rat::one(),
        _ => parse_rat_field(st, "null_expectation_upper")?,
    };
    if null_exp > Rat::one() {
        let mut w = BTreeMap::new();
        w.insert("kind".to_string(), JsonVal::Str("NULL_EXPECTATION_GT_ONE".to_string()));
        w.insert("null_expectation_upper".to_string(), JsonVal::Str(null_exp.format_pq()));
        w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
        return Ok(Err(("BLACK_SUPER_UNIT_NULL_EXPECTATION".to_string(), JsonVal::Obj(w))));
    }
    Ok(Ok(if stopped { Rat::one() } else { ev }))
}

fn resolve_bet_lambda(
    st: &BTreeMap<String, JsonVal>,
    idx: usize,
    prior_count: usize,
    cum_dev: Rat,
    cfg: &MartingaleCfg,
) -> Result<EfactorStepOut, String> {
    if get_str(st, "schedule").unwrap_or("explicit") != "causal_prefix" {
        return Ok(Ok(parse_rat_field(st, "bet_fraction")?));
    }
    let lam_hat = compute_causal_lambda(
        prior_count,
        cum_dev,
        cfg.support_min,
        cfg.support_max,
        cfg.null_mean,
    )?;
    let Some(val) = st.get("bet_fraction") else {
        return Ok(Ok(lam_hat));
    };
    if matches!(val, JsonVal::Null) {
        return Ok(Ok(lam_hat));
    }
    let supplied = parse_rat_field(st, "bet_fraction")?;
    if supplied == lam_hat {
        return Ok(Ok(supplied));
    }
    let mut w = BTreeMap::new();
    w.insert("expected_bet".to_string(), JsonVal::Str(lam_hat.format_pq()));
    w.insert("kind".to_string(), JsonVal::Str("CAUSAL_PREFIX_MISMATCH".to_string()));
    w.insert("observed_bet".to_string(), JsonVal::Str(supplied.format_pq()));
    w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
    Ok(Err(("BLACK_HINDSIGHT_LEAK".to_string(), JsonVal::Obj(w))))
}

fn check_bet_endpoints(
    lam: Rat,
    raw_lam: Rat,
    idx: usize,
    cfg: &MartingaleCfg,
) -> Result<Option<StepReject>, String> {
    let d_min = cfg.support_min.checked_sub(cfg.null_mean)?;
    let d_max = cfg.support_max.checked_sub(cfg.null_mean)?;
    let e_min = Rat::one().checked_add(lam.checked_mul(d_min)?)?;
    let e_max = Rat::one().checked_add(lam.checked_mul(d_max)?)?;
    if e_min >= Rat::zero() && e_max >= Rat::zero() {
        return Ok(None);
    }
    let (bad_ep, bad_val) = if e_min < Rat::zero() {
        (cfg.support_min, e_min)
    } else {
        (cfg.support_max, e_max)
    };
    let mut w = BTreeMap::new();
    w.insert("bet_fraction".to_string(), JsonVal::Str(raw_lam.format_pq()));
    w.insert("endpoint_factor".to_string(), JsonVal::Str(bad_val.format_pq()));
    w.insert("kind".to_string(), JsonVal::Str("SUPPORT_BANKRUPTCY_RISK".to_string()));
    w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
    w.insert("violating_endpoint".to_string(), JsonVal::Str(bad_ep.format_pq()));
    Ok(Some(("BLACK_NEGATIVE_WEALTH_BET".to_string(), JsonVal::Obj(w))))
}

fn build_domain_violation(outcome: Rat, idx: usize, cfg: &MartingaleCfg) -> StepReject {
    let mut w = BTreeMap::new();
    w.insert("kind".to_string(), JsonVal::Str("OUTCOME_OUTSIDE_SUPPORT".to_string()));
    w.insert("outcome".to_string(), JsonVal::Str(outcome.format_pq()));
    w.insert("step_index".to_string(), JsonVal::Num(idx as i128));
    w.insert("support_max".to_string(), JsonVal::Str(cfg.support_max.format_pq()));
    w.insert("support_min".to_string(), JsonVal::Str(cfg.support_min.format_pq()));
    ("BLACK_DOMAIN_VIOLATION".to_string(), JsonVal::Obj(w))
}

fn check_outcome_and_factor(
    lam: Rat,
    outcome: Rat,
    idx: usize,
    cfg: &MartingaleCfg,
) -> Result<BetStepOut, String> {
    if outcome < cfg.support_min || outcome > cfg.support_max {
        return Ok(Err(build_domain_violation(outcome, idx, cfg)));
    }
    let dev = outcome.checked_sub(cfg.null_mean)?;
    Ok(Ok((Rat::one().checked_add(lam.checked_mul(dev)?)?, outcome)))
}

fn eval_bet_step(
    st: &BTreeMap<String, JsonVal>,
    idx: usize,
    prior_count: usize,
    cum_dev: Rat,
    cfg: &MartingaleCfg,
    stopped: bool,
) -> Result<BetStepOut, String> {
    let raw_lam = match resolve_bet_lambda(st, idx, prior_count, cum_dev, cfg)? {
        Ok(l) => l,
        Err(rej) => return Ok(Err(rej)),
    };
    let lam = if stopped { Rat::zero() } else { raw_lam };
    if let Some(rej) = check_bet_endpoints(lam, raw_lam, idx, cfg)? {
        return Ok(Err(rej));
    }
    check_outcome_and_factor(lam, parse_rat_field(st, "outcome")?, idx, cfg)
}

fn parse_ebh_alpha_and_arr(obj: &BTreeMap<String, JsonVal>) -> Result<(Rat, &[JsonVal]), String> {
    let alpha = parse_rat_field(obj, "alpha")?;
    if alpha <= Rat::zero() || alpha >= Rat::one() || alpha.den > (1i128 << 40) {
        return Err("INVALID_ALPHA_RANGE".to_string());
    }
    let Some(JsonVal::Arr(arr)) = obj.get("e_values") else {
        return Err("MISSING_EVALUES_ARRAY".to_string());
    };
    if arr.is_empty() || arr.len() > MAX_STREAM_STEPS {
        return Err("INVALID_EVALUES_COUNT".to_string());
    }
    Ok((alpha, arr))
}

fn build_ebh_negative_out(alpha: Rat, k_total: usize, idx: usize, ev: Rat) -> Result<JsonVal, String> {
    let req_k1 = Rat::new(k_total as i128, 1)?.checked_div(alpha)?;
    let mut w = BTreeMap::new();
    w.insert("e_value".to_string(), JsonVal::Str(ev.format_pq()));
    w.insert("index".to_string(), JsonVal::Num(idx as i128));
    let mut out = BTreeMap::new();
    out.insert("alpha".to_string(), JsonVal::Str(alpha.format_pq()));
    out.insert("arithmetic_mean_emerger".to_string(), JsonVal::Str("0/1".to_string()));
    out.insert("effective_threshold".to_string(), JsonVal::Null);
    out.insert("hypothesis_count".to_string(), JsonVal::Num(k_total as i128));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("reason_code".to_string(), JsonVal::Str("BLACK_NEGATIVE_EVALUE".to_string()));
    out.insert("rejected_count".to_string(), JsonVal::Num(0));
    out.insert("rejected_indices".to_string(), JsonVal::Arr(Vec::new()));
    out.insert("top_shortfall".to_string(), JsonVal::Str(req_k1.format_pq()));
    out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    out.insert("violation_witness".to_string(), JsonVal::Obj(w));
    Ok(JsonVal::with_receipt(out))
}

fn collect_ebh_values(
    arr: &[JsonVal],
    alpha: Rat,
) -> Result<EbhCollectOut, String> {
    let k_total = arr.len();
    let mut vals = Vec::with_capacity(k_total);
    let mut sum_e = Rat::zero();
    for (idx, item) in arr.iter().enumerate() {
        let ev = match item {
            JsonVal::Str(s) => Rat::parse(s)?,
            JsonVal::Num(n) => Rat::new(*n, 1)?,
            _ => return Err("INVALID_EVALUE_ITEM".to_string()),
        };
        if ev < Rat::zero() {
            return Ok(Err(build_ebh_negative_out(alpha, k_total, idx, ev)?));
        }
        sum_e = sum_e.add_trunc_dyadic(ev, 48);
        vals.push((idx, ev));
    }
    Ok(Ok((vals, sum_e)))
}

fn find_ebh_k_star(vals: &[(usize, Rat)], k_total: usize, alpha: Rat) -> Result<usize, String> {
    let mut k_star = 0usize;
    for (rank_zero, (_, ev)) in vals.iter().enumerate() {
        let k = rank_zero + 1;
        let req = Rat::new(k_total as i128, k as i128)?.checked_div(alpha)?;
        if *ev >= req {
            k_star = k;
        }
    }
    Ok(k_star)
}

pub fn handle_ebh_fdr(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let (alpha, arr) = parse_ebh_alpha_and_arr(obj)?;
    let (mut vals, sum_e) = match collect_ebh_values(arr, alpha)? {
        Ok(pair) => pair,
        Err(neg_json) => return Ok(neg_json),
    };
    let k_total = vals.len();
    let arith_mean = sum_e
        .checked_div(Rat::new(k_total as i128, 1)?)
        .unwrap_or_else(|_| sum_e.trunc_toward_zero_dyadic(32));
    vals.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let k_star = find_ebh_k_star(&vals, k_total, alpha)?;
    assemble_ebh_response(alpha, arith_mean, &vals, k_total, k_star)
}

fn assemble_ebh_response(
    alpha: Rat,
    arith_mean: Rat,
    vals: &[(usize, Rat)],
    k_total: usize,
    k_star: usize,
) -> Result<JsonVal, String> {
    let mut out = BTreeMap::new();
    out.insert("alpha".to_string(), JsonVal::Str(alpha.format_pq()));
    out.insert("arithmetic_mean_emerger".to_string(), JsonVal::Str(arith_mean.format_pq()));
    out.insert("hypothesis_count".to_string(), JsonVal::Num(k_total as i128));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    if k_star > 0 {
        let mut rej: Vec<usize> = vals.iter().take(k_star).map(|(idx, _)| *idx).collect();
        rej.sort_unstable();
        let eff = Rat::new(k_total as i128, k_star as i128)?.checked_div(alpha)?;
        out.insert("effective_threshold".to_string(), JsonVal::Str(eff.format_pq()));
        out.insert("reason_code".to_string(), JsonVal::Str("WHITE_EBH_DISCOVERIES".to_string()));
        out.insert("rejected_count".to_string(), JsonVal::Num(k_star as i128));
        out.insert(
            "rejected_indices".to_string(),
            JsonVal::Arr(rej.into_iter().map(|i| JsonVal::Num(i as i128)).collect()),
        );
        out.insert("top_shortfall".to_string(), JsonVal::Str("0/1".to_string()));
        out.insert("verdict".to_string(), JsonVal::Str("WHITE".to_string()));
    } else {
        let req_k1 = Rat::new(k_total as i128, 1)?.checked_div(alpha)?;
        let shortfall = req_k1.checked_sub(vals[0].1)?;
        out.insert("effective_threshold".to_string(), JsonVal::Str(req_k1.format_pq()));
        out.insert("reason_code".to_string(), JsonVal::Str("BLACK_NO_EBH_DISCOVERIES".to_string()));
        out.insert("rejected_count".to_string(), JsonVal::Num(0));
        out.insert("rejected_indices".to_string(), JsonVal::Arr(Vec::new()));
        out.insert("top_shortfall".to_string(), JsonVal::Str(shortfall.format_pq()));
        out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    }
    out.insert("violation_witness".to_string(), JsonVal::Null);
    Ok(JsonVal::with_receipt(out))
}
