use std::collections::BTreeMap;

pub fn has_bidi_or_nul(text: &str) -> bool {
    text.chars().any(|c| {
        let code = c as u32;
        code == 0 || (0x202A..=0x202E).contains(&code) || (0x2066..=0x2069).contains(&code)
    })
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff = ab.len() ^ bb.len();
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let next = [a, b, c, d, e, f, g, hh];
        for (dst, add) in h.iter_mut().zip(next) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

pub fn json_escape_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => out.push_str(&format!("\\u{code:04x}")),
            _ if code <= 0x7e => out.push(ch),
            _ if code <= 0xffff => out.push_str(&format!("\\u{code:04x}")),
            _ => {
                let adj = code - 0x10000;
                let hi = 0xd800 + (adj >> 10);
                let lo = 0xdc00 + (adj & 0x3ff);
                out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
            }
        }
    }
    out.push('"');
    out
}

impl JsonVal {
    pub fn to_canonical(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Self::Num(n) => n.to_string(),
            Self::Str(s) => json_escape_ascii(s),
            Self::Arr(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_canonical).collect();
                format!("[{}]", parts.join(","))
            }
            Self::Obj(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json_escape_ascii(k), v.to_canonical()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }

    pub fn with_receipt(mut map: BTreeMap<String, JsonVal>) -> JsonVal {
        map.remove("receipt_sha256");
        let canonical = JsonVal::Obj(map.clone()).to_canonical();
        let digest = sha256_hex(canonical.as_bytes());
        map.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
        JsonVal::Obj(map)
    }
}

pub struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

const MAX_JSON_DEPTH: usize = 64;
const BYTE_LBRACE: u8 = 0x7b;
const BYTE_RBRACE: u8 = 0x7d;
const BYTE_LBRACK: u8 = 0x5b;
const BYTE_RBRACK: u8 = 0x5d;

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    pub fn parse_root(&mut self) -> Result<JsonVal, String> {
        let val = self.parse_val()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("TRAILING_JSON_TOKENS".to_string());
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON_DEPTH_EXCEEDED".to_string());
        }
        match self.peek() {
            Some(BYTE_LBRACE) => self.parse_obj(),
            Some(BYTE_LBRACK) => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't' | b'f') => self.parse_bool(),
            Some(b'n') => self.parse_null(),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            _ => Err("INVALID_JSON_VALUE".to_string()),
        }
    }

    fn parse_null(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonVal::Null)
        } else {
            Err("INVALID_NULL".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonVal::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonVal::Bool(false))
        } else {
            Err("INVALID_BOOL".to_string())
        }
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos < self.bytes.len()
            && (self.bytes[self.pos] == b'.'
                || self.bytes[self.pos] == b'e'
                || self.bytes[self.pos] == b'E')
        {
            return Err("IEEE754_FLOAT_REJECTED".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        s.parse::<i128>()
            .map(JsonVal::Num)
            .map_err(|_| "INTEGER_OVERFLOW".to_string())
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos).ok_or("EOF_IN_ESCAPE")?;
                self.pos += 1;
                out.push(self.decode_escape(esc)?);
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|e| e.to_string())?;
                out.push_str(slice);
            }
        }
        Err("UNTERMINATED_STRING".to_string())
    }

    fn decode_escape(&mut self, esc: u8) -> Result<char, String> {
        match esc {
            b'"' | b'\\' | b'/' => Ok(esc as char),
            b'b' => Ok('\x08'),
            b'f' => Ok('\x0c'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.decode_unicode_escape(),
            _ => Err("INVALID_ESCAPE".to_string()),
        }
    }

    fn decode_unicode_escape(&mut self) -> Result<char, String> {
        let end = self.pos + 4;
        let hex = self.bytes.get(self.pos..end).ok_or("SHORT_UNICODE_ESC")?;
        self.pos = end;
        let hs = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
        let code = u32::from_str_radix(hs, 16).map_err(|e| e.to_string())?;
        char::from_u32(code).ok_or_else(|| "INVALID_SCALAR".to_string())
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        if self.peek() == Some(BYTE_RBRACK) {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(BYTE_RBRACK) => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("EXPECTED_COMMA_OR_BRACKET".to_string()),
            }
        }
    }

    fn parse_obj_entry(&mut self) -> Result<(String, JsonVal), String> {
        if self.peek() != Some(b'"') {
            return Err("EXPECTED_OBJECT_KEY".to_string());
        }
        let key = self.parse_str()?;
        if self.peek() != Some(b':') {
            return Err("EXPECTED_COLON".to_string());
        }
        self.pos += 1;
        Ok((key, self.parse_val()?))
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut map = BTreeMap::new();
        if self.peek() == Some(BYTE_RBRACE) {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            let (key, val) = self.parse_obj_entry()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(BYTE_RBRACE) => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("EXPECTED_COMMA_OR_BRACE".to_string()),
            }
        }
    }
}

pub fn get_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> Option<&'a str> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

pub fn get_bool(obj: &BTreeMap<String, JsonVal>, key: &str, default: bool) -> bool {
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => *b,
        _ => default,
    }
}

pub fn get_i128(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<i128> {
    match obj.get(key) {
        Some(JsonVal::Num(n)) => Some(*n),
        _ => None,
    }
}
