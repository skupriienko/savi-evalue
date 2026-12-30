use std::cmp::Ordering;

pub const MAX_EXACT_INT: i128 = (1i128 << 62) - 1;
pub const COMPRESS_BOUND_U128: u128 = (1u128 << 40) - 1;
pub const COMPRESS_BOUND_I128: i128 = (1i128 << 40) - 1;
pub const DYADIC_FLOOR_BITS: usize = 36;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rat {
    pub num: i128,
    pub den: i128,
}

pub fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

pub fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

impl Rat {
    pub fn new(num: i128, den: i128) -> Result<Self, String> {
        if den == 0 {
            return Err("ZERO_DENOMINATOR".to_string());
        }
        let (mut n, mut d) = if den < 0 {
            (
                num.checked_neg().ok_or("RATIONAL_BOUND_EXCEEDED")?,
                den.checked_neg().ok_or("RATIONAL_BOUND_EXCEEDED")?,
            )
        } else {
            (num, den)
        };
        if n == 0 {
            return Ok(Self { num: 0, den: 1 });
        }
        let g = gcd_u128(n.unsigned_abs(), d.unsigned_abs()) as i128;
        n /= g;
        d /= g;
        if n.abs() > MAX_EXACT_INT || d > MAX_EXACT_INT {
            return Err("RATIONAL_BOUND_EXCEEDED".to_string());
        }
        Ok(Self { num: n, den: d })
    }

    pub const fn zero() -> Self {
        Self { num: 0, den: 1 }
    }

    pub const fn one() -> Self {
        Self { num: 1, den: 1 }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("EMPTY_RATIONAL".to_string());
        }
        if let Some((lhs, rhs)) = s.split_once('/') {
            let p = lhs
                .trim()
                .parse::<i128>()
                .map_err(|_| format!("INVALID_RATIONAL: {s}"))?;
            let q = rhs
                .trim()
                .parse::<i128>()
                .map_err(|_| format!("INVALID_RATIONAL: {s}"))?;
            if q <= 0 {
                return Err(format!("NON_POSITIVE_DENOMINATOR: {s}"));
            }
            return Self::new(p, q);
        }
        if let Some((int_part, frac_part)) = s.split_once('.') {
            return Self::parse_decimal(s, int_part, frac_part);
        }
        let p = s
            .parse::<i128>()
            .map_err(|_| format!("INVALID_RATIONAL: {s}"))?;
        Self::new(p, 1)
    }

    fn parse_decimal(full: &str, int_part: &str, frac_part: &str) -> Result<Self, String> {
        let neg = int_part.starts_with('-');
        let digits_int = int_part.strip_prefix(['-', '+']).unwrap_or(int_part);
        Self::validate_decimal_parts(full, digits_int, frac_part)?;
        let scale = 10i128.pow(frac_part.len() as u32);
        let whole = digits_int
            .parse::<i128>()
            .map_err(|_| "RATIONAL_BOUND_EXCEEDED".to_string())?;
        let frac = frac_part
            .parse::<i128>()
            .map_err(|_| "RATIONAL_BOUND_EXCEEDED".to_string())?;
        let combined = whole
            .checked_mul(scale)
            .and_then(|v| v.checked_add(frac))
            .ok_or("RATIONAL_BOUND_EXCEEDED")?;
        Self::new(if neg { -combined } else { combined }, scale)
    }

    fn validate_decimal_parts(full: &str, digits_int: &str, frac_part: &str) -> Result<(), String> {
        let ok_int = !digits_int.is_empty() && digits_int.bytes().all(|b| b.is_ascii_digit());
        let ok_frac = !frac_part.is_empty() && frac_part.bytes().all(|b| b.is_ascii_digit());
        if !(ok_int && ok_frac) {
            return Err(format!("INVALID_DECIMAL: {full}"));
        }
        if frac_part.len() > 18 {
            return Err("DECIMAL_PRECISION_EXCEEDED".to_string());
        }
        Ok(())
    }

    pub fn format_pq(self) -> String {
        format!("{}/{}", self.num, self.den)
    }

    pub fn neg_checked(self) -> Self {
        Self {
            num: -self.num,
            den: self.den,
        }
    }

    pub fn inv(self) -> Result<Self, String> {
        if self.num == 0 {
            return Err("ZERO_INVERSION".to_string());
        }
        Self::new(self.den, self.num)
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, String> {
        let g = gcd_u128(self.den.unsigned_abs(), rhs.den.unsigned_abs()) as i128;
        let left = self
            .num
            .checked_mul(rhs.den / g)
            .ok_or("RATIONAL_OVERFLOW")?;
        let right = rhs
            .num
            .checked_mul(self.den / g)
            .ok_or("RATIONAL_OVERFLOW")?;
        let num = left.checked_add(right).ok_or("RATIONAL_OVERFLOW")?;
        let den = (self.den / g)
            .checked_mul(rhs.den)
            .ok_or("RATIONAL_OVERFLOW")?;
        Self::reduce_i128(num, den)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, String> {
        self.checked_add(rhs.neg_checked())
    }

    pub fn checked_mul(self, rhs: Self) -> Result<Self, String> {
        if self.num == 0 || rhs.num == 0 {
            return Ok(Self::zero());
        }
        let g1 = gcd_u128(self.num.unsigned_abs(), rhs.den.unsigned_abs()) as i128;
        let g2 = gcd_u128(rhs.num.unsigned_abs(), self.den.unsigned_abs()) as i128;
        let num = (self.num / g1)
            .checked_mul(rhs.num / g2)
            .ok_or("RATIONAL_OVERFLOW")?;
        let den = (self.den / g2)
            .checked_mul(rhs.den / g1)
            .ok_or("RATIONAL_OVERFLOW")?;
        Self::new(num, den)
    }

    pub fn checked_div(self, rhs: Self) -> Result<Self, String> {
        self.checked_mul(rhs.inv()?)
    }

    fn reduce_i128(num: i128, den: i128) -> Result<Self, String> {
        if num == 0 {
            return Ok(Self::zero());
        }
        let g = gcd_u128(num.unsigned_abs(), den.unsigned_abs()) as i128;
        Self::new(num / g, den / g)
    }

    pub fn trunc_toward_zero_dyadic(self, bits: usize) -> Self {
        let cap = 1i128 << bits;
        if self.den <= cap {
            return self;
        }
        let neg = self.num < 0;
        let abs_num = self.num.unsigned_abs();
        let den = self.den.unsigned_abs();
        let shifted = floor_shift_div_u128(abs_num, den, bits);
        let g = gcd_u128(shifted, 1u128 << bits);
        let r_num = (shifted / g) as i128;
        let r_den = ((1u128 << bits) / g) as i128;
        Self {
            num: if neg { -r_num } else { r_num },
            den: r_den,
        }
    }

    pub fn add_trunc_dyadic(self, rhs: Self, bits: usize) -> Self {
        let g = gcd_u128(self.den.unsigned_abs(), rhs.den.unsigned_abs()) as i128;
        let d1 = self.den / g;
        let d2 = rhs.den / g;
        if let (Some(l), Some(r), Some(den)) = (
            self.num.checked_mul(d2),
            rhs.num.checked_mul(d1),
            d1.checked_mul(rhs.den),
        ) {
            if let Some(sum) = l.checked_add(r) {
                if sum == 0 {
                    return Self::zero();
                }
                let rg = gcd_u128(sum.unsigned_abs(), den.unsigned_abs()) as i128;
                let rn = sum / rg;
                let rd = den / rg;
                if rn.abs() <= MAX_EXACT_INT && rd <= MAX_EXACT_INT {
                    return Self { num: rn, den: rd }.trunc_toward_zero_dyadic(bits);
                }
            }
        }
        let a = self.trunc_toward_zero_dyadic(bits);
        let b = rhs.trunc_toward_zero_dyadic(bits);
        a.checked_add(b)
            .unwrap_or(a)
            .trunc_toward_zero_dyadic(bits)
    }

    pub fn mul_nonneg_floor_conserved(self, rhs: Self) -> Result<(Self, bool), String> {
        if self.num < 0 || rhs.num < 0 {
            return Err("NEGATIVE_FACTOR_IN_CONSERVED_MUL".to_string());
        }
        if self.num == 0 || rhs.num == 0 {
            return Ok((Self::zero(), false));
        }
        let p1 = self.num.unsigned_abs();
        let q1 = self.den.unsigned_abs();
        let p2 = rhs.num.unsigned_abs();
        let q2 = rhs.den.unsigned_abs();
        let g1 = gcd_u128(p1, q2);
        let g2 = gcd_u128(p2, q1);
        let num = (p1 / g1) * (p2 / g2);
        let den = (q1 / g2) * (q2 / g1);
        if num <= COMPRESS_BOUND_U128 && den <= COMPRESS_BOUND_U128 {
            return Ok((
                Self {
                    num: num as i128,
                    den: den as i128,
                },
                false,
            ));
        }
        let whole = num / den;
        if whole >= COMPRESS_BOUND_U128 {
            return Ok((
                Self {
                    num: COMPRESS_BOUND_I128,
                    den: 1,
                },
                true,
            ));
        }
        let whole_bits = (128 - whole.leading_zeros()) as usize;
        let shift = DYADIC_FLOOR_BITS.min(40usize.saturating_sub(whole_bits));
        let frac = floor_rem_shift_div_u128(num % den, den, shift);
        let c_num = (whole << shift) + frac;
        let c_den = 1u128 << shift;
        let g = gcd_u128(c_num, c_den);
        Ok((
            Self {
                num: (c_num / g) as i128,
                den: (c_den / g) as i128,
            },
            true,
        ))
    }
}

pub fn floor_rem_shift_div_u128(mut rem: u128, den: u128, shift: usize) -> u128 {
    let mut frac = 0u128;
    for _ in 0..shift {
        rem <<= 1;
        frac <<= 1;
        if rem >= den {
            rem -= den;
            frac |= 1;
        }
    }
    frac
}

pub fn floor_shift_div_u128(num: u128, den: u128, shift: usize) -> u128 {
    let whole = num / den;
    let frac = floor_rem_shift_div_u128(num % den, den, shift);
    (whole << shift) + frac
}

pub fn cmp_u128_rat(mut n1: u128, mut d1: u128, mut n2: u128, mut d2: u128) -> Ordering {
    let mut flipped = false;
    loop {
        let q1 = n1 / d1;
        let q2 = n2 / d2;
        if q1 != q2 {
            return if flipped { q2.cmp(&q1) } else { q1.cmp(&q2) };
        }
        let r1 = n1 % d1;
        let r2 = n2 % d2;
        if r1 == 0 && r2 == 0 {
            return Ordering::Equal;
        }
        if r1 == 0 {
            return if flipped {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        if r2 == 0 {
            return if flipped {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        n1 = d1;
        d1 = r1;
        n2 = d2;
        d2 = r2;
        flipped = !flipped;
    }
}

impl Ord for Rat {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.num.cmp(&0), other.num.cmp(&0)) {
            (Ordering::Less, Ordering::Equal | Ordering::Greater) => Ordering::Less,
            (Ordering::Equal, Ordering::Greater) => Ordering::Less,
            (Ordering::Equal, Ordering::Equal) => Ordering::Equal,
            (Ordering::Equal | Ordering::Greater, Ordering::Less) => Ordering::Greater,
            (Ordering::Greater, Ordering::Equal) => Ordering::Greater,
            (Ordering::Greater, Ordering::Greater) => cmp_u128_rat(
                self.num.unsigned_abs(),
                self.den.unsigned_abs(),
                other.num.unsigned_abs(),
                other.den.unsigned_abs(),
            ),
            (Ordering::Less, Ordering::Less) => cmp_u128_rat(
                other.num.unsigned_abs(),
                other.den.unsigned_abs(),
                self.num.unsigned_abs(),
                self.den.unsigned_abs(),
            ),
        }
    }
}

impl PartialOrd for Rat {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
