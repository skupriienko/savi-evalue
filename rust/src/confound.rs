use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json_sha256::{get_bool, get_str, JsonVal};
use crate::rational::{gcd_u128, isqrt_u128, Rat};

const MAX_DAG_NODES: usize = 10_000;

fn parse_rat_field(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Rat, String> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Rat::parse(s),
        Some(JsonVal::Num(n)) => Rat::new(*n, 1),
        _ => Err(format!("MISSING_OR_INVALID_RATIONAL: {key}")),
    }
}

struct IsqrtCert {
    e_floor: Rat,
    e_ceil: Rat,
    radicand: u128,
    root_floor: u128,
    scale: u128,
    exact_square: bool,
}

fn vanderweele_floor_cert(r: Rat) -> Result<IsqrtCert, String> {
    if r < Rat::one() {
        return Err("NORMALIZED_RR_MUST_BE_AT_LEAST_ONE".to_string());
    }
    let p = r.num.unsigned_abs();
    let q = r.den.unsigned_abs();
    let scale: u128 = if p < (1u128 << 43) { 1_000_000 } else { 1 };
    let radicand = p * (p - q) * scale * scale;
    let root_floor = isqrt_u128(radicand);
    let exact_square = root_floor * root_floor == radicand;

    let f_num = p * scale + root_floor;
    let f_den = q * scale;
    let g_f = gcd_u128(f_num, f_den);
    let e_floor = Rat::new((f_num / g_f) as i128, (f_den / g_f) as i128)?;

    let e_ceil = if exact_square {
        e_floor
    } else {
        let c_num = p * scale + root_floor + 1;
        let g_c = gcd_u128(c_num, f_den);
        Rat::new((c_num / g_c) as i128, (f_den / g_c) as i128)?
    };
    Ok(IsqrtCert {
        e_floor,
        e_ceil,
        radicand,
        root_floor,
        scale,
        exact_square,
    })
}

struct MechEdge {
    src: String,
    dst: String,
    contradicted: bool,
}

struct MechAudit {
    ok: bool,
    pathway: Option<Vec<String>>,
    witness: JsonVal,
}

struct DagBuild {
    nodes: BTreeSet<String>,
    adj_all: BTreeMap<String, BTreeSet<String>>,
    adj_valid: BTreeMap<String, BTreeSet<String>>,
    parents: BTreeMap<String, BTreeSet<String>>,
    self_loop_node: String,
    has_masking: bool,
}

fn build_dag(exposure: &str, outcome: &str, edges: &[MechEdge]) -> Result<DagBuild, String> {
    let mut nodes = BTreeSet::new();
    nodes.insert(exposure.to_string());
    nodes.insert(outcome.to_string());
    for e in edges {
        nodes.insert(e.src.clone());
        nodes.insert(e.dst.clone());
    }
    if nodes.len() > MAX_DAG_NODES {
        return Err("DAG_NODE_LIMIT_EXCEEDED".to_string());
    }
    let mut adj_all: BTreeMap<String, BTreeSet<String>> =
        nodes.iter().map(|n| (n.clone(), BTreeSet::new())).collect();
    let mut adj_valid = adj_all.clone();
    let mut parents = adj_all.clone();
    let mut self_loop_node = String::new();
    for e in edges {
        if e.src == e.dst && self_loop_node.is_empty() {
            self_loop_node = e.src.clone();
        }
        insert_edge_maps(&mut adj_all, &mut adj_valid, &mut parents, e);
    }
    Ok(DagBuild {
        nodes,
        adj_all,
        adj_valid,
        parents,
        self_loop_node,
        has_masking: edges.iter().any(|e| e.contradicted),
    })
}

fn insert_edge_maps(
    adj_all: &mut BTreeMap<String, BTreeSet<String>>,
    adj_valid: &mut BTreeMap<String, BTreeSet<String>>,
    parents: &mut BTreeMap<String, BTreeSet<String>>,
    e: &MechEdge,
) {
    if let Some(s) = adj_all.get_mut(&e.src) {
        s.insert(e.dst.clone());
    }
    if let Some(p) = parents.get_mut(&e.dst) {
        p.insert(e.src.clone());
    }
    if !e.contradicted {
        if let Some(s) = adj_valid.get_mut(&e.src) {
            s.insert(e.dst.clone());
        }
    }
}

fn audit_mechanism(
    exposure: &str,
    outcome: &str,
    edges: &[MechEdge],
    conditioned: &BTreeSet<String>,
) -> Result<MechAudit, String> {
    let dag = build_dag(exposure, outcome, edges)?;
    let cycle_nodes = find_cycle_nodes(&dag.nodes, &dag.adj_all, &dag.self_loop_node);
    let is_acyclic = cycle_nodes.is_empty();
    let colliders = find_collider_violations(&dag.parents, &dag.adj_all, conditioned);
    let pathway = shortest_pathway(exposure, outcome, &dag.adj_valid);
    let ok = is_acyclic && !dag.has_masking && colliders.is_empty() && pathway.is_some();
    let witness = if ok {
        JsonVal::Null
    } else {
        build_mech_witness(
            is_acyclic,
            &cycle_nodes,
            dag.has_masking,
            &colliders,
            pathway.is_some(),
        )
    };
    Ok(MechAudit { ok, pathway, witness })
}

fn drain_kahn_queue(
    adj_all: &BTreeMap<String, BTreeSet<String>>,
    in_deg: &mut BTreeMap<String, usize>,
) {
    let mut q: VecDeque<String> = in_deg
        .iter()
        .filter(|(_, &d)| d == 0)
        .map(|(n, _)| n.clone())
        .collect();
    while let Some(u) = q.pop_front() {
        for v in adj_all.get(&u).into_iter().flatten() {
            if let Some(d) = in_deg.get_mut(v) {
                *d -= 1;
                if *d == 0 {
                    q.push_back(v.clone());
                }
            }
        }
    }
}

fn find_cycle_nodes(
    nodes: &BTreeSet<String>,
    adj_all: &BTreeMap<String, BTreeSet<String>>,
    self_loop_node: &str,
) -> Vec<String> {
    let mut in_deg: BTreeMap<String, usize> = nodes.iter().map(|n| (n.clone(), 0)).collect();
    for dst in adj_all.values().flatten() {
        if let Some(d) = in_deg.get_mut(dst) {
            *d += 1;
        }
    }
    drain_kahn_queue(adj_all, &mut in_deg);
    let mut cyc: Vec<String> = in_deg
        .into_iter()
        .filter(|(_, d)| *d > 0)
        .map(|(n, _)| n)
        .collect();
    if cyc.is_empty() && !self_loop_node.is_empty() {
        cyc.push(self_loop_node.to_string());
    }
    cyc.sort();
    cyc
}

fn find_collider_violations(
    parents: &BTreeMap<String, BTreeSet<String>>,
    adj_all: &BTreeMap<String, BTreeSet<String>>,
    conditioned: &BTreeSet<String>,
) -> Vec<String> {
    if conditioned.is_empty() {
        return Vec::new();
    }
    let mut forbidden = BTreeSet::new();
    let mut q = VecDeque::new();
    for (node, pars) in parents {
        if pars.len() >= 2 && forbidden.insert(node.clone()) {
            q.push_back(node.clone());
        }
    }
    while let Some(u) = q.pop_front() {
        if let Some(targets) = adj_all.get(&u) {
            for v in targets {
                if forbidden.insert(v.clone()) {
                    q.push_back(v.clone());
                }
            }
        }
    }
    conditioned
        .iter()
        .filter(|n| forbidden.contains(*n))
        .cloned()
        .collect()
}

fn shortest_pathway(
    exposure: &str,
    outcome: &str,
    adj_valid: &BTreeMap<String, BTreeSet<String>>,
) -> Option<Vec<String>> {
    let mut prev: BTreeMap<String, String> = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert(exposure.to_string());
    q.push_back(exposure.to_string());

    while let Some(u) = q.pop_front() {
        if u == outcome {
            let mut path = vec![outcome.to_string()];
            let mut cur = outcome.to_string();
            while let Some(p) = prev.get(&cur) {
                path.push(p.clone());
                cur = p.clone();
            }
            path.reverse();
            return Some(path);
        }
        if let Some(targets) = adj_valid.get(&u) {
            for v in targets {
                if visited.insert(v.clone()) {
                    prev.insert(v.clone(), u.clone());
                    q.push_back(v.clone());
                }
            }
        }
    }
    None
}

fn build_mech_witness(
    is_acyclic: bool,
    cycle_nodes: &[String],
    has_masking: bool,
    colliders: &[String],
    has_pathway: bool,
) -> JsonVal {
    let mut w = BTreeMap::new();
    let kind = if !is_acyclic {
        "CYCLIC_MECHANISM_DAG"
    } else if has_masking {
        "MASKING_CONTRADICTION"
    } else if !colliders.is_empty() {
        "COLLIDER_CONDITIONING"
    } else {
        "MISSING_MECHANISTIC_PATHWAY"
    };
    w.insert(
        "cycle_nodes".to_string(),
        JsonVal::Arr(cycle_nodes.iter().cloned().map(JsonVal::Str).collect()),
    );
    w.insert("has_masking".to_string(), JsonVal::Bool(has_masking));
    w.insert("has_pathway".to_string(), JsonVal::Bool(has_pathway));
    w.insert("kind".to_string(), JsonVal::Str(kind.to_string()));
    w.insert(
        "violating_colliders".to_string(),
        JsonVal::Arr(colliders.iter().cloned().map(JsonVal::Str).collect()),
    );
    JsonVal::Obj(w)
}

fn check_confound_homonym(obj: &BTreeMap<String, JsonVal>) -> Result<(), String> {
    let savi_tag = matches!(
        get_str(obj, "kind"),
        Some("savi_betting_wealth" | "savi_evalue" | "ville_martingale")
    );
    if savi_tag || obj.contains_key("bet_fraction") || obj.contains_key("final_wealth") {
        return Err("HOMONYM_TYPE_ERROR".to_string());
    }
    Ok(())
}

fn parse_confound_rr_inputs(obj: &BTreeMap<String, JsonVal>) -> Result<(Rat, Rat, Rat, Rat), String> {
    let point_rr = parse_rat_field(obj, "point_rr")?;
    let ci_low = parse_rat_field(obj, "ci_low")?;
    let ci_high = parse_rat_field(obj, "ci_high")?;
    let c_max = parse_rat_field(obj, "c_max")?;
    validate_confound_bounds(point_rr, ci_low, ci_high, c_max)?;
    Ok((point_rr, ci_low, ci_high, c_max))
}

fn validate_confound_bounds(pt: Rat, lo: Rat, hi: Rat, c_max: Rat) -> Result<(), String> {
    if lo <= Rat::zero() || !(lo <= pt && pt <= hi) {
        return Err("INVALID_CI_ORDERING".to_string());
    }
    if c_max < Rat::one() {
        return Err("INVALID_C_MAX".to_string());
    }
    Ok(())
}

fn normalize_rr_scale(pt: Rat, lo: Rat, hi: Rat) -> Result<(bool, bool, Rat, Rat), String> {
    let protective = pt < Rat::one();
    let null_straddled = lo <= Rat::one() && Rat::one() <= hi;
    let norm_point = if protective { pt.inv()? } else { pt };
    let norm_ci = if null_straddled {
        Rat::one()
    } else if protective {
        hi.inv()?
    } else {
        lo
    };
    Ok((protective, null_straddled, norm_point, norm_ci))
}

fn resolve_confound_verdict(
    confounding_ok: bool,
    mech_ok: bool,
    null_straddled: bool,
) -> (&'static str, &'static str) {
    match (confounding_ok, mech_ok) {
        (true, true) => ("WHITE", "WHITE_DUAL_EVIDENCE_ROBUST"),
        (false, false) => ("BLACK", "BLACK_DUAL_AXIS_FAILURE"),
        (false, true) if null_straddled => ("BLACK", "BLACK_NULL_STRADDLED_CI"),
        (false, true) => ("BLACK", "BLACK_CONFOUNDING_SUBTHRESHOLD"),
        (true, false) => ("BLACK", "BLACK_BROKEN_MECHANISM"),
    }
}

fn parse_exposure_outcome(obj: &BTreeMap<String, JsonVal>) -> Result<(&str, &str), String> {
    let exposure = get_str(obj, "exposure").unwrap_or("").trim();
    let outcome = get_str(obj, "outcome").unwrap_or("").trim();
    if exposure.is_empty() || outcome.is_empty() || exposure == outcome {
        return Err("INVALID_EXPOSURE_OR_OUTCOME".to_string());
    }
    Ok((exposure, outcome))
}

pub fn handle_confound_bound(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    check_confound_homonym(obj)?;
    let (point_rr, ci_low, ci_high, c_max) = parse_confound_rr_inputs(obj)?;
    let (exposure, outcome) = parse_exposure_outcome(obj)?;
    let (protective, null_straddled, norm_point, norm_ci) =
        normalize_rr_scale(point_rr, ci_low, ci_high)?;
    let pt_cert = vanderweele_floor_cert(norm_point)?;
    let ci_cert = vanderweele_floor_cert(norm_ci)?;
    let confounding_ok = ci_cert.e_floor >= c_max;
    let mech = audit_mechanism(exposure, outcome, &parse_edges(obj)?, &parse_conditioned(obj)?)?;
    let (verdict, reason_code) = resolve_confound_verdict(confounding_ok, mech.ok, null_straddled);
    Ok(assemble_confound_response(
        c_max,
        &pt_cert,
        &ci_cert,
        confounding_ok,
        &mech,
        norm_ci,
        null_straddled,
        protective,
        verdict,
        reason_code,
    ))
}

#[allow(clippy::too_many_arguments)]
fn assemble_confound_response(
    c_max: Rat,
    pt_cert: &IsqrtCert,
    ci_cert: &IsqrtCert,
    confounding_ok: bool,
    mech: &MechAudit,
    norm_ci: Rat,
    null_straddled: bool,
    protective: bool,
    verdict: &str,
    reason_code: &str,
) -> JsonVal {
    let mut causal_ev = BTreeMap::new();
    causal_ev.insert(
        "ci_evalue_floor".to_string(),
        JsonVal::Str(ci_cert.e_floor.format_pq()),
    );
    causal_ev.insert(
        "kind".to_string(),
        JsonVal::Str("vanderweele_causal_evalue".to_string()),
    );
    causal_ev.insert(
        "point_evalue_floor".to_string(),
        JsonVal::Str(pt_cert.e_floor.format_pq()),
    );

    let mut cert_obj = BTreeMap::new();
    cert_obj.insert(
        "exact_square".to_string(),
        JsonVal::Bool(ci_cert.exact_square),
    );
    cert_obj.insert(
        "isqrt_floor_str".to_string(),
        JsonVal::Str(ci_cert.root_floor.to_string()),
    );
    cert_obj.insert(
        "radicand_str".to_string(),
        JsonVal::Str(ci_cert.radicand.to_string()),
    );
    cert_obj.insert("scale".to_string(), JsonVal::Num(ci_cert.scale as i128));

    let nullifying = if confounding_ok {
        JsonVal::Null
    } else {
        let mut nc = BTreeMap::new();
        nc.insert(
            "rr_uy".to_string(),
            JsonVal::Str(ci_cert.e_ceil.format_pq()),
        );
        nc.insert(
            "rr_xu".to_string(),
            JsonVal::Str(ci_cert.e_ceil.format_pq()),
        );
        JsonVal::Obj(nc)
    };

    let mut out = BTreeMap::new();
    out.insert(
        "broken_mechanism_witness".to_string(),
        mech.witness.clone(),
    );
    out.insert("c_max".to_string(), JsonVal::Str(c_max.format_pq()));
    out.insert("causal_evalue".to_string(), JsonVal::Obj(causal_ev));
    out.insert("confounding_ok".to_string(), JsonVal::Bool(confounding_ok));
    out.insert("isqrt_certificate".to_string(), JsonVal::Obj(cert_obj));
    out.insert("mechanism_ok".to_string(), JsonVal::Bool(mech.ok));
    out.insert(
        "normalized_ci_limit".to_string(),
        JsonVal::Str(norm_ci.format_pq()),
    );
    out.insert("null_straddled".to_string(), JsonVal::Bool(null_straddled));
    out.insert("nullifying_confounder".to_string(), nullifying);
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert(
        "pathway".to_string(),
        match &mech.pathway {
            Some(p) => JsonVal::Arr(p.iter().cloned().map(JsonVal::Str).collect()),
            None => JsonVal::Null,
        },
    );
    out.insert(
        "protective_inverted".to_string(),
        JsonVal::Bool(protective),
    );
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    JsonVal::with_receipt(out)
}

fn parse_edges(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<MechEdge>, String> {
    let mut edges = Vec::new();
    let Some(JsonVal::Arr(arr)) = obj.get("mechanism_edges") else {
        return Ok(edges);
    };
    for item in arr {
        let JsonVal::Obj(m) = item else {
            return Err("INVALID_MECHANISM_EDGE".to_string());
        };
        let src = get_str(m, "src").unwrap_or("").trim().to_string();
        let dst = get_str(m, "dst").unwrap_or("").trim().to_string();
        if src.is_empty() || dst.is_empty() {
            return Err("EMPTY_EDGE_ENDPOINT".to_string());
        }
        edges.push(MechEdge {
            src,
            dst,
            contradicted: get_bool(m, "contradicted", false),
        });
    }
    Ok(edges)
}

fn parse_conditioned(obj: &BTreeMap<String, JsonVal>) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let Some(JsonVal::Arr(arr)) = obj.get("conditioned_nodes") else {
        return Ok(out);
    };
    for item in arr {
        let JsonVal::Str(s) = item else {
            return Err("INVALID_CONDITIONED_NODE".to_string());
        };
        let t = s.trim();
        if !t.is_empty() {
            out.insert(t.to_string());
        }
    }
    Ok(out)
}
