use std::collections::{BTreeMap, BTreeSet};

use crate::json_sha256::{ct_eq_str, get_bool, get_i128, get_str, sha256_hex, JsonVal};
use crate::rational::Rat;

#[derive(Clone)]
struct TripwireSpec {
    id: String,
    metric: String,
    direction: String,
    trip_bound: Rat,
    reset_bound: Rat,
}

struct ContractCore {
    contract_id: String,
    observable_metric: String,
    falsifier_predicate: String,
    sesoi_delta: Rat,
    tripwires: Vec<TripwireSpec>,
}

fn parse_rat_field(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Rat, String> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Rat::parse(s),
        Some(JsonVal::Num(n)) => Rat::new(*n, 1),
        _ => Err(format!("MISSING_OR_INVALID_RATIONAL: {key}")),
    }
}

fn is_vacuous_falsifier(text: &str) -> bool {
    let low = text.trim().to_ascii_lowercase();
    if low.len() < 4 {
        return true;
    }
    matches!(
        low.as_str(),
        "none" | "never" | "false" | "true" | "n/a" | "unfalsifiable" | "always true"
    )
}

fn parse_contract_core(
    obj: &BTreeMap<String, JsonVal>,
    min_tripwires: usize,
) -> Result<ContractCore, String> {
    let contract_id = get_str(obj, "contract_id").unwrap_or("").trim().to_string();
    let observable_metric = get_str(obj, "observable_metric")
        .unwrap_or("")
        .trim()
        .to_string();
    let falsifier_predicate = get_str(obj, "falsifier_predicate")
        .unwrap_or("")
        .trim()
        .to_string();
    if contract_id.is_empty() || observable_metric.is_empty() {
        return Err("MISSING_CONTRACT_IDENTITY_OR_METRIC".to_string());
    }
    if is_vacuous_falsifier(&falsifier_predicate) {
        return Err("VACUOUS_POPPER_FALSIFIER".to_string());
    }
    let sesoi_delta = parse_rat_field(obj, "sesoi_delta")?;
    if sesoi_delta <= Rat::zero() {
        return Err("SESOI_DELTA_MUST_BE_POSITIVE".to_string());
    }
    let Some(JsonVal::Arr(tw_arr)) = obj.get("tripwires") else {
        return Err("MISSING_TRIPWIRES_ARRAY".to_string());
    };
    if tw_arr.len() < min_tripwires {
        return Err("INSUFFICIENT_KLEIN_TRIPWIRES".to_string());
    }
    let mut seen_ids = BTreeSet::new();
    let mut tripwires = Vec::with_capacity(tw_arr.len());
    for item in tw_arr {
        let JsonVal::Obj(m) = item else {
            return Err("INVALID_TRIPWIRE_OBJECT".to_string());
        };
        tripwires.push(parse_one_tripwire(m, &mut seen_ids)?);
    }
    Ok(ContractCore {
        contract_id,
        observable_metric,
        falsifier_predicate,
        sesoi_delta,
        tripwires,
    })
}

fn validate_schmitt_bounds(direction: &str, trip_bound: Rat, reset_bound: Rat) -> Result<(), String> {
    if direction != "upper" && direction != "lower" {
        return Err("INVALID_TRIPWIRE_DIRECTION".to_string());
    }
    let bad_upper = direction == "upper" && reset_bound > trip_bound;
    let bad_lower = direction == "lower" && reset_bound < trip_bound;
    if bad_upper || bad_lower {
        return Err("INVALID_SCHMITT_HYSTERESIS".to_string());
    }
    Ok(())
}

fn parse_one_tripwire(
    m: &BTreeMap<String, JsonVal>,
    seen_ids: &mut BTreeSet<String>,
) -> Result<TripwireSpec, String> {
    let id = get_str(m, "id").unwrap_or("").trim().to_string();
    let metric = get_str(m, "metric").unwrap_or("").trim().to_string();
    let direction = get_str(m, "direction").unwrap_or("upper").trim().to_string();
    if id.is_empty() || metric.is_empty() || !seen_ids.insert(id.clone()) {
        return Err("INVALID_OR_DUPLICATE_TRIPWIRE_ID".to_string());
    }
    let trip_bound = parse_rat_field(m, "trip_bound")?;
    let reset_bound = match m.get("reset_bound") {
        Some(JsonVal::Null) | None => trip_bound,
        _ => parse_rat_field(m, "reset_bound")?,
    };
    validate_schmitt_bounds(&direction, trip_bound, reset_bound)?;
    Ok(TripwireSpec {
        id,
        metric,
        direction,
        trip_bound,
        reset_bound,
    })
}

fn contract_core_to_map(c: &ContractCore) -> BTreeMap<String, JsonVal> {
    let mut m = BTreeMap::new();
    m.insert(
        "contract_id".to_string(),
        JsonVal::Str(c.contract_id.clone()),
    );
    m.insert(
        "falsifier_predicate".to_string(),
        JsonVal::Str(c.falsifier_predicate.clone()),
    );
    m.insert(
        "observable_metric".to_string(),
        JsonVal::Str(c.observable_metric.clone()),
    );
    m.insert(
        "sesoi_delta".to_string(),
        JsonVal::Str(c.sesoi_delta.format_pq()),
    );
    let tws: Vec<JsonVal> = c
        .tripwires
        .iter()
        .map(|tw| {
            let mut tm = BTreeMap::new();
            tm.insert("direction".to_string(), JsonVal::Str(tw.direction.clone()));
            tm.insert("id".to_string(), JsonVal::Str(tw.id.clone()));
            tm.insert("metric".to_string(), JsonVal::Str(tw.metric.clone()));
            tm.insert(
                "reset_bound".to_string(),
                JsonVal::Str(tw.reset_bound.format_pq()),
            );
            tm.insert(
                "trip_bound".to_string(),
                JsonVal::Str(tw.trip_bound.format_pq()),
            );
            JsonVal::Obj(tm)
        })
        .collect();
    m.insert("tripwires".to_string(), JsonVal::Arr(tws));
    m
}

pub fn handle_seal_contract(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let min_tw = get_i128(obj, "min_tripwires").unwrap_or(1).max(1) as usize;
    let contract_src = match obj.get("contract") {
        Some(JsonVal::Obj(c)) => c,
        _ => obj,
    };
    let core = parse_contract_core(contract_src, min_tw)?;
    let mut cmap = contract_core_to_map(&core);
    let canonical = JsonVal::Obj(cmap.clone()).to_canonical();
    let seal = sha256_hex(canonical.as_bytes());
    cmap.insert("seal_sha256".to_string(), JsonVal::Str(seal.clone()));

    let mut out = BTreeMap::new();
    out.insert("contract".to_string(), JsonVal::Obj(cmap));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("seal_sha256".to_string(), JsonVal::Str(seal));
    Ok(JsonVal::with_receipt(out))
}

fn is_seal_matching(claimed: &str, computed: &str, expected: Option<&str>) -> bool {
    !claimed.is_empty()
        && ct_eq_str(claimed, computed)
        && expected.is_none_or(|exp| ct_eq_str(exp, computed))
}

fn parse_verify_ci_and_p(
    obj: &BTreeMap<String, JsonVal>,
) -> Result<(Rat, Rat, Option<Rat>), String> {
    let ci_low = parse_rat_field(obj, "ci_low")?;
    let ci_high = parse_rat_field(obj, "ci_high")?;
    if ci_low > ci_high {
        return Err("INVALID_CI_ORDERING".to_string());
    }
    let nhst_p = match obj.get("nhst_p_value") {
        Some(JsonVal::Null) | None => None,
        _ => Some(parse_rat_field(obj, "nhst_p_value")?),
    };
    Ok((ci_low, ci_high, nhst_p))
}

pub fn handle_verify_tost_tripwire(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let Some(JsonVal::Obj(contract_obj)) = obj.get("contract") else {
        return Err("MISSING_CONTRACT_OBJECT".to_string());
    };
    let core = parse_contract_core(contract_obj, 1)?;
    let computed_seal = sha256_hex(JsonVal::Obj(contract_core_to_map(&core)).to_canonical().as_bytes());
    let claimed_seal = get_str(contract_obj, "seal_sha256").unwrap_or("");
    let expected_opt = get_str(obj, "expected_seal_sha256").filter(|s| !s.is_empty());

    if !is_seal_matching(claimed_seal, &computed_seal, expected_opt) {
        return Ok(build_tamper_response(
            &core,
            claimed_seal,
            &computed_seal,
            expected_opt,
        ));
    }
    let (ci_low, ci_high, nhst_p) = parse_verify_ci_and_p(obj)?;
    let prior_latched = get_bool(obj, "prior_latched", false);
    let (latched, breaching_tw, warn_ids) = eval_schmitt_stream(obj, &core, prior_latched)?;
    Ok(assemble_verify_response(
        &core,
        ci_low,
        ci_high,
        nhst_p,
        latched,
        breaching_tw,
        warn_ids,
    ))
}

fn build_tamper_response(
    core: &ContractCore,
    claimed: &str,
    computed: &str,
    expected: Option<&str>,
) -> JsonVal {
    let mut tw = BTreeMap::new();
    tw.insert(
        "claimed_seal_sha256".to_string(),
        JsonVal::Str(claimed.to_string()),
    );
    tw.insert(
        "computed_seal_sha256".to_string(),
        JsonVal::Str(computed.to_string()),
    );
    tw.insert(
        "expected_seal_sha256".to_string(),
        match expected {
            Some(e) => JsonVal::Str(e.to_string()),
            None => JsonVal::Null,
        },
    );

    let mut out = BTreeMap::new();
    out.insert("breaching_tripwire".to_string(), JsonVal::Null);
    out.insert(
        "contract_id".to_string(),
        JsonVal::Str(core.contract_id.clone()),
    );
    out.insert("latched".to_string(), JsonVal::Bool(true));
    out.insert("nhst_fallacy_blocked".to_string(), JsonVal::Bool(false));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str("BLACK_POST_HOC_TAMPER".to_string()),
    );
    out.insert("schmitt_warning_ids".to_string(), JsonVal::Arr(Vec::new()));
    out.insert("seal_valid".to_string(), JsonVal::Bool(false));
    out.insert(
        "sesoi_delta".to_string(),
        JsonVal::Str(core.sesoi_delta.format_pq()),
    );
    out.insert("tamper_witness".to_string(), JsonVal::Obj(tw));
    out.insert("tost_equivalent".to_string(), JsonVal::Bool(false));
    out.insert("unruled_out_effect_witness".to_string(), JsonVal::Null);
    out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    JsonVal::with_receipt(out)
}

fn eval_schmitt_stream(
    obj: &BTreeMap<String, JsonVal>,
    core: &ContractCore,
    prior_latched: bool,
) -> Result<(bool, JsonVal, Vec<String>), String> {
    let mut latched = prior_latched;
    let mut breaching: Option<JsonVal> = if prior_latched {
        let mut b = BTreeMap::new();
        b.insert(
            "direction".to_string(),
            JsonVal::Str("prior_latch".to_string()),
        );
        b.insert(
            "metric".to_string(),
            JsonVal::Str(core.observable_metric.clone()),
        );
        b.insert("observed_value".to_string(), JsonVal::Str("0/1".to_string()));
        b.insert("tick".to_string(), JsonVal::Num(0));
        b.insert("trip_bound".to_string(), JsonVal::Str("0/1".to_string()));
        b.insert(
            "tripwire_id".to_string(),
            JsonVal::Str("PRIOR_EPOCH_LATCH".to_string()),
        );
        Some(JsonVal::Obj(b))
    } else {
        None
    };

    let mut warn_active: BTreeMap<String, bool> = core
        .tripwires
        .iter()
        .map(|tw| (tw.id.clone(), false))
        .collect();

    if let Some(JsonVal::Arr(obs_arr)) = obj.get("observations") {
        for (idx, item) in obs_arr.iter().enumerate() {
            let JsonVal::Obj(obs) = item else {
                return Err("INVALID_OBSERVATION_OBJECT".to_string());
            };
            let tick = get_i128(obs, "tick").unwrap_or((idx + 1) as i128);
            let Some(JsonVal::Obj(metrics)) = obs.get("metrics") else {
                continue;
            };
            for tw in &core.tripwires {
                if !metrics.contains_key(&tw.metric) {
                    continue;
                }
                let val = parse_rat_field(metrics, &tw.metric)?;
                step_one_schmitt(tw, val, tick, &mut latched, &mut breaching, &mut warn_active);
            }
        }
    }

    let warn_ids: Vec<String> = warn_active
        .into_iter()
        .filter(|(_, active)| *active)
        .map(|(k, _)| k)
        .collect();
    Ok((latched, breaching.unwrap_or(JsonVal::Null), warn_ids))
}

fn step_one_schmitt(
    tw: &TripwireSpec,
    val: Rat,
    tick: i128,
    latched: &mut bool,
    breaching: &mut Option<JsonVal>,
    warn_active: &mut BTreeMap<String, bool>,
) {
    let tripped = if tw.direction == "upper" {
        val >= tw.trip_bound
    } else {
        val <= tw.trip_bound
    };
    let in_warn = if tw.direction == "upper" {
        val >= tw.reset_bound
    } else {
        val <= tw.reset_bound
    };
    if tripped {
        *latched = true;
        warn_active.insert(tw.id.clone(), true);
        if breaching.is_none() {
            let mut b = BTreeMap::new();
            b.insert("direction".to_string(), JsonVal::Str(tw.direction.clone()));
            b.insert("metric".to_string(), JsonVal::Str(tw.metric.clone()));
            b.insert(
                "observed_value".to_string(),
                JsonVal::Str(val.format_pq()),
            );
            b.insert("tick".to_string(), JsonVal::Num(tick));
            b.insert(
                "trip_bound".to_string(),
                JsonVal::Str(tw.trip_bound.format_pq()),
            );
            b.insert("tripwire_id".to_string(), JsonVal::Str(tw.id.clone()));
            *breaching = Some(JsonVal::Obj(b));
        }
    } else if in_warn {
        warn_active.insert(tw.id.clone(), true);
    } else {
        warn_active.insert(tw.id.clone(), false);
    }
}

fn select_unruled_witness(ci_low: Rat, ci_high: Rat, delta: Rat, tost_eq: bool) -> JsonVal {
    if tost_eq {
        return JsonVal::Null;
    }
    let neg_delta = delta.neg_checked();
    if ci_high >= delta && ci_low <= neg_delta {
        let pick = if ci_high >= ci_low.neg_checked() { ci_high } else { ci_low };
        return JsonVal::Str(pick.format_pq());
    }
    let pick = if ci_high >= delta { ci_high } else { ci_low };
    JsonVal::Str(pick.format_pq())
}

fn resolve_tost_verdict(
    latched: bool,
    tost_eq: bool,
    entirely_outside: bool,
) -> (&'static str, &'static str) {
    if latched {
        return ("BLACK", "BLACK_TRIPWIRE_HALT");
    }
    if !tost_eq {
        let code = if entirely_outside {
            "BLACK_EFFECT_DIFFERENT"
        } else {
            "BLACK_UNDERPOWERED_INCONCLUSIVE"
        };
        return ("BLACK", code);
    }
    ("WHITE", "WHITE_TOST_EQUIVALENT")
}

fn assemble_verify_response(
    core: &ContractCore,
    ci_low: Rat,
    ci_high: Rat,
    nhst_p: Option<Rat>,
    latched: bool,
    breaching_tw: JsonVal,
    warn_ids: Vec<String>,
) -> JsonVal {
    let delta = core.sesoi_delta;
    let neg_delta = delta.neg_checked();
    let tost_eq = neg_delta < ci_low && ci_high < delta;
    let entirely_outside = ci_low >= delta || ci_high <= neg_delta;
    let unruled_witness = select_unruled_witness(ci_low, ci_high, delta, tost_eq);
    let nhst_blocked = !tost_eq && nhst_p.is_some_and(|p| p > Rat { num: 1, den: 20 });
    let (verdict, reason_code) = resolve_tost_verdict(latched, tost_eq, entirely_outside);

    let mut out = BTreeMap::new();
    out.insert("breaching_tripwire".to_string(), breaching_tw);
    out.insert("contract_id".to_string(), JsonVal::Str(core.contract_id.clone()));
    out.insert("latched".to_string(), JsonVal::Bool(latched));
    out.insert("nhst_fallacy_blocked".to_string(), JsonVal::Bool(nhst_blocked));
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code.to_string()));
    out.insert(
        "schmitt_warning_ids".to_string(),
        JsonVal::Arr(warn_ids.into_iter().map(JsonVal::Str).collect()),
    );
    out.insert("seal_valid".to_string(), JsonVal::Bool(true));
    out.insert("sesoi_delta".to_string(), JsonVal::Str(delta.format_pq()));
    out.insert("tamper_witness".to_string(), JsonVal::Null);
    out.insert("tost_equivalent".to_string(), JsonVal::Bool(tost_eq));
    out.insert("unruled_out_effect_witness".to_string(), unruled_witness);
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    JsonVal::with_receipt(out)
}
