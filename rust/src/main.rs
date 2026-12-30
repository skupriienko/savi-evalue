#![forbid(unsafe_code)]

mod confound;
mod json_sha256;
mod rational;
mod tripwire;
mod ville;

use std::io::{self, Read};

use confound::handle_confound_bound;
use json_sha256::{get_str, has_bidi_or_nul, json_escape_ascii, JsonParser, JsonVal};
use tripwire::{handle_seal_contract, handle_verify_tost_tripwire};
use ville::{handle_ebh_fdr, handle_step_martingale};

const MAX_STDIN_BYTES: usize = 4_194_304;

fn err_json(msg: &str) -> String {
    format!("{{\"error\":{},\"ok\":false}}", json_escape_ascii(msg))
}

fn dispatch(input: &str) -> String {
    if has_bidi_or_nul(input) {
        return err_json("REJECTED_BIDI_OR_NUL");
    }
    let mut parser = JsonParser::new(input);
    let val = match parser.parse_root() {
        Ok(v) => v,
        Err(e) => return err_json(&e),
    };
    let JsonVal::Obj(obj) = val else {
        return err_json("EXPECTED_JSON_OBJECT");
    };
    let cmd = get_str(&obj, "cmd").unwrap_or("");
    let res = match cmd {
        "ping" => {
            return "{\"ok\":true,\"protocol\":\"json-stdio-v1\",\"worker\":\"savi-evalue-worker\"}"
                .to_string();
        }
        "step_martingale" => handle_step_martingale(&obj),
        "ebh_fdr" => handle_ebh_fdr(&obj),
        "confound_bound" => handle_confound_bound(&obj),
        "seal_contract" => handle_seal_contract(&obj),
        "verify_tost_tripwire" => handle_verify_tost_tripwire(&obj),
        other => Err(format!("UNKNOWN_CMD: {other}")),
    };
    match res {
        Ok(v) => v.to_canonical(),
        Err(e) => err_json(&e),
    }
}

fn main() {
    let mut buf = Vec::new();
    let mut handle = io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    if handle.read_to_end(&mut buf).is_err() {
        println!("{}", err_json("STDIN_READ_ERROR"));
        return;
    }
    if buf.len() > MAX_STDIN_BYTES {
        println!("{}", err_json("PAYLOAD_TOO_LARGE"));
        return;
    }
    let Ok(input) = String::from_utf8(buf) else {
        println!("{}", err_json("INVALID_UTF8"));
        return;
    };
    println!("{}", dispatch(&input));
}

#[cfg(test)]
mod tests {
    use super::*;
    use json_sha256::sha256_hex;
    use rational::{isqrt_u128, Rat};

    #[test]
    fn test_sha256_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_rational_parse_and_isqrt() -> Result<(), String> {
        let r = Rat::parse("0.05")?;
        assert_eq!(r.format_pq(), "1/20");
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(1_000_000_000_000), 1_000_000);
        assert_eq!(isqrt_u128(1_000_000_000_000 - 1), 999_999);
        Ok(())
    }

    #[test]
    fn test_ville_martingale_and_bankruptcy_guard() {
        let ok_cmd = r#"{"cmd":"step_martingale","alpha":"1/20","support_min":"0/1","support_max":"1/1","null_mean":"1/2","steps":[{"mode":"efactor","e_value":"5/1"},{"mode":"efactor","e_value":"4/1"}]}"#;
        let out = dispatch(ok_cmd);
        assert!(out.contains("\"verdict\":\"WHITE\""));

        let bad_bet = r#"{"cmd":"step_martingale","alpha":"1/20","support_min":"0/1","support_max":"1/1","null_mean":"1/2","steps":[{"mode":"bet","outcome":"1/1","bet_fraction":"3/1","schedule":"explicit"}]}"#;
        let out_bad = dispatch(bad_bet);
        assert!(out_bad.contains("BLACK_NEGATIVE_WEALTH_BET"));
    }

    #[test]
    fn test_confound_protective_and_mechanism() {
        let cmd = r#"{"cmd":"confound_bound","point_rr":"2/5","ci_low":"1/4","ci_high":"1/2","c_max":"3/1","exposure":"X","outcome":"Y","mechanism_edges":[{"src":"X","dst":"M","contradicted":false},{"src":"M","dst":"Y","contradicted":false}],"conditioned_nodes":[]}"#;
        let out = dispatch(cmd);
        assert!(out.contains("\"verdict\":\"WHITE\""));
        assert!(out.contains("\"protective_inverted\":true"));
    }

    #[test]
    fn test_tripwire_seal_and_strict_tost() -> Result<(), String> {
        let seal_cmd = r#"{"cmd":"seal_contract","contract":{"contract_id":"c1","observable_metric":"lat","falsifier_predicate":"abs(lat) >= 1/100","sesoi_delta":"1/100","tripwires":[{"id":"t1","metric":"err","direction":"upper","trip_bound":"5/100","reset_bound":"3/100"}]}}"#;
        let sealed = dispatch(seal_cmd);
        assert!(sealed.contains("\"ok\":true"));

        let mut p = JsonParser::new(&sealed);
        let JsonVal::Obj(m) = p.parse_root()? else {
            return Err("expected obj".to_string());
        };
        let Some(c_val) = m.get("contract") else {
            return Err("missing contract".to_string());
        };
        let contract_json = c_val.to_canonical();
        let boundary_cmd = format!(
            "{{\"cmd\":\"verify_tost_tripwire\",\"contract\":{contract_json},\"ci_low\":\"-1/100\",\"ci_high\":\"1/200\",\"observations\":[]}}"
        );
        let res = dispatch(&boundary_cmd);
        assert!(res.contains("\"verdict\":\"BLACK\""));
        assert!(res.contains("BLACK_UNDERPOWERED_INCONCLUSIVE"));
        Ok(())
    }

    #[test]
    fn test_bidi_rejected_pre_parse() {
        let out = dispatch("{\"cmd\":\"ping\",\"x\":\"\u{202E}\"}");
        assert!(out.contains("REJECTED_BIDI_OR_NUL"));
    }
}
