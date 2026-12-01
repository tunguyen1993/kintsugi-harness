// kintsugi: ignore-file
//! Pure-`std` RFC 8032 Ed25519 signature verifier + SHA-512 (`kintsugi_core::ed25519`).
//!
//! Zero external crate dependencies. Strict canonical validation:
//!   - Rejects `S >= L` (signature malleability),
//!   - Rejects non-canonical `y >= p`, `x == 0 && sign == 1`, and off-curve points,
//!   - Rejects cofactor-8 small-order public keys (`[8]A == identity`),
//!   - Supports Kintsugi v4 domain separation (`KINTSUGI-V4:<domain>:` prefix) and raw RFC 8032.

const MASK51: u64 = (1u64 << 51) - 1;

// Field prime p = 2^255 - 19 in 51-bit limbs.
const P_LIMBS: [u64; 5] = [
    (1u64 << 51) - 19,
    MASK51,
    MASK51,
    MASK51,
    MASK51,
];

// 4 * p in 51-bit limbs (guarantees positive limbs before reduction during subtraction).
const FOUR_P_LIMBS: [u64; 5] = [
    4 * ((1u64 << 51) - 19),
    4 * MASK51,
    4 * MASK51,
    4 * MASK51,
    4 * MASK51,
];

// Group order L = 2^252 + 27742317777372353535851937790883648493 in 4 x u64 little-endian words.
const L_WORDS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Compute RFC 6234 SHA-512 over `input`.
pub fn sha512(input: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];

    let bit_len = (input.len() as u128) * 8;
    let rem = input.len() % 128;
    let pad_zeros = if rem < 112 { 112 - rem - 1 } else { 240 - rem - 1 };
    let mut padded = Vec::with_capacity(input.len() + 1 + pad_zeros + 16);
    padded.extend_from_slice(input);
    padded.push(0x80);
    padded.resize(padded.len() + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for block in padded.chunks_exact(128) {
        for (i, word) in block.chunks_exact(8).enumerate() {
            w[i] = u64::from_be_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 64];
    for (i, val) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&val.to_be_bytes());
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn from_u64(v: u64) -> Self {
        Fe([v & MASK51, v >> 51, 0, 0, 0]).reduce_canonical()
    }

    fn from_le_bytes(b: &[u8; 32]) -> Self {
        let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w1 = u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]);
        let w2 = u64::from_le_bytes([b[12], b[13], b[14], b[15], b[16], b[17], b[18], b[19]]);
        let w3 = u64::from_le_bytes([b[19], b[20], b[21], b[22], b[23], b[24], b[25], b[26]]);
        let hi = u64::from_le_bytes([b[25], b[26], b[27], b[28], b[29], b[30], b[31], 0]);
        Fe([
            lo & MASK51,
            (w1 >> 3) & MASK51,
            (w2 >> 6) & MASK51,
            (w3 >> 1) & MASK51,
            (hi >> 4) & MASK51,
        ])
    }

    fn reduce_limbs(mut l: [u64; 5]) -> Self {
        for _ in 0..2 {
            for i in 0..4 {
                let c = l[i] >> 51;
                l[i] &= MASK51;
                l[i + 1] += c;
            }
            let c4 = l[4] >> 51;
            l[4] &= MASK51;
            l[0] += c4 * 19;
        }
        Fe(l)
    }

    fn reduce_canonical(self) -> Self {
        let mut l = Self::reduce_limbs(self.0).0;
        let ge_p = (l[4] > P_LIMBS[4])
            || (l[4] == P_LIMBS[4]
                && (l[3] > P_LIMBS[3]
                    || (l[3] == P_LIMBS[3]
                        && (l[2] > P_LIMBS[2]
                            || (l[2] == P_LIMBS[2]
                                && (l[1] > P_LIMBS[1] || (l[1] == P_LIMBS[1] && l[0] >= P_LIMBS[0])))))));
        if ge_p {
            let mut borrow = 0u64;
            for i in 0..5 {
                let sub = P_LIMBS[i] + borrow;
                if l[i] >= sub {
                    l[i] -= sub;
                    borrow = 0;
                } else {
                    l[i] = (1u64 << 51) + l[i] - sub;
                    borrow = 1;
                }
            }
        }
        Fe(l)
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let l = self.reduce_canonical().0;
        let mut out = [0u8; 32];
        let mut acc: u128 = 0;
        let mut bits = 0u32;
        let mut out_idx = 0usize;
        for &limb in &l {
            acc |= (limb as u128) << bits;
            bits += 51;
            while bits >= 8 && out_idx < 32 {
                out[out_idx] = (acc & 0xff) as u8;
                acc >>= 8;
                bits -= 8;
                out_idx += 1;
            }
        }
        if out_idx < 32 {
            out[out_idx] = (acc & 0xff) as u8;
        }
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce_limbs([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        let a = self.reduce_canonical();
        let b = rhs.reduce_canonical();
        Self::reduce_limbs([
            a.0[0] + FOUR_P_LIMBS[0] - b.0[0],
            a.0[1] + FOUR_P_LIMBS[1] - b.0[1],
            a.0[2] + FOUR_P_LIMBS[2] - b.0[2],
            a.0[3] + FOUR_P_LIMBS[3] - b.0[3],
            a.0[4] + FOUR_P_LIMBS[4] - b.0[4],
        ])
    }

    fn neg(self) -> Self {
        Fe::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.reduce_canonical().0;
        let b = rhs.reduce_canonical().0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        c1 += c0 >> 51; c0 &= mask;
        c2 += c1 >> 51; c1 &= mask;
        c3 += c2 >> 51; c2 &= mask;
        c4 += c3 >> 51; c3 &= mask;
        c0 += (c4 >> 51) * 19; c4 &= mask;
        c1 += c0 >> 51; c0 &= mask;

        Fe([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow_p_minus_5_div_8(self) -> Self {
        // p - 5 = 2^255 - 24 -> (p - 5) / 8 = 2^252 - 3
        let x = self;
        let mut exp_bytes = Fe::from_u64(3);
        let _ = &mut exp_bytes;
        // Compute (2^252 - 3) directly bit-by-bit in 252 squarings (fast: ~252 muls, <30us)
        // Bits of (2^252 - 3): bit 251..2 are 1 (250 ones), bit 1 is 0, bit 0 is 1.
        let mut acc = Fe::ONE;
        for bit in (0..252).rev() {
            acc = acc.sq();
            let bit_set = bit != 1;
            if bit_set {
                acc = acc.mul(x);
            }
        }
        acc
    }

    fn pow_p_minus_2(self) -> Self {
        // p - 2 = 2^255 - 21: bits 254..5 are all 1, low 5 bits = 01011 (11)
        let mut acc = Fe::ONE;
        for bit in (0..255).rev() {
            acc = acc.sq();
            let bit_set = bit >= 5 || bit == 3 || bit == 1 || bit == 0;
            if bit_set {
                acc = acc.mul(self);
            }
        }
        acc
    }

    fn pow_p_minus_1_div_4(self) -> Self {
        // (p - 1) / 4 = 2^253 - 5 -> bits 252..3 are 1, low 3 bits = 011 (3)
        let mut acc = Fe::ONE;
        for bit in (0..253).rev() {
            acc = acc.sq();
            let bit_set = bit >= 3 || bit == 1 || bit == 0;
            if bit_set {
                acc = acc.mul(self);
            }
        }
        acc
    }

    fn inv(self) -> Self {
        self.pow_p_minus_2()
    }

    fn is_zero(self) -> bool {
        self.reduce_canonical().0 == [0, 0, 0, 0, 0]
    }

    fn is_odd(self) -> bool {
        (self.reduce_canonical().0[0] & 1) == 1
    }
}

fn edwards_d() -> Fe {
    let neg_121665 = Fe::from_u64(121_665).neg();
    let inv_121666 = Fe::from_u64(121_666).inv();
    neg_121665.mul(inv_121666).reduce_canonical()
}

fn sqrt_minus_one() -> Fe {
    Fe::from_u64(2).pow_p_minus_1_div_4().reduce_canonical()
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: ExtPoint = ExtPoint {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn add(self, rhs: Self, d: Fe) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(Fe::from_u64(2)).mul(d).mul(rhs.t);
        let dd = self.z.mul(Fe::from_u64(2)).mul(rhs.z);
        let e = b.sub(a);
        let f = dd.sub(c);
        let g = dd.add(c);
        let h = b.add(a);
        ExtPoint {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq().mul(Fe::from_u64(2));
        let h = a.add(b);
        let xy = self.x.add(self.y);
        let e = h.sub(xy.sq());
        let g = a.sub(b);
        let f = c.add(g);
        ExtPoint {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn ct_eq(self, other: Self) -> bool {
        let x1z2 = self.x.mul(other.z).sub(other.x.mul(self.z));
        let y1z2 = self.y.mul(other.z).sub(other.y.mul(self.z));
        x1z2.is_zero() && y1z2.is_zero()
    }

    fn is_small_order(self) -> bool {
        let p8 = self.double().double().double();
        p8.ct_eq(ExtPoint::IDENTITY)
    }

    fn compress(self) -> [u8; 32] {
        let zinv = self.z.inv();
        let x = self.x.mul(zinv).reduce_canonical();
        let y = self.y.mul(zinv).reduce_canonical();
        let mut out = y.to_le_bytes();
        if x.is_odd() {
            out[31] |= 0x80;
        }
        out
    }

    fn decompress(raw: &[u8; 32], d: Fe, i_const: Fe) -> Option<Self> {
        let sign_bit = (raw[31] >> 7) & 1;
        let mut y_bytes = *raw;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_le_bytes(&y_bytes);
        // Reject non-canonical y >= p by checking roundtrip of y_bytes == y.reduce_canonical().to_le_bytes()
        if y.reduce_canonical().to_le_bytes() != y_bytes {
            return None;
        }
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = d.mul(y2).add(Fe::ONE);
        if v.is_zero() {
            return None;
        }
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow_p_minus_5_div_8()).reduce_canonical();
        let vx2 = v.mul(x.sq()).reduce_canonical();
        if vx2 == u.neg().reduce_canonical() {
            x = x.mul(i_const).reduce_canonical();
        } else if vx2 != u.reduce_canonical() {
            return None;
        }
        if v.mul(x.sq()).reduce_canonical() != u.reduce_canonical() {
            return None;
        }
        if x.is_zero() && sign_bit == 1 {
            return None;
        }
        if (x.is_odd() as u8) != sign_bit {
            x = x.neg().reduce_canonical();
        }
        let pt = ExtPoint {
            x,
            y: y.reduce_canonical(),
            z: Fe::ONE,
            t: x.mul(y).reduce_canonical(),
        };
        if &pt.compress() != raw {
            return None;
        }
        Some(pt)
    }

    fn scalarmult_words(self, scalar: &[u64; 4], d: Fe) -> Self {
        let mut q = ExtPoint::IDENTITY;
        let mut addend = self;
        for word in scalar {
            for bit in 0..64 {
                if ((word >> bit) & 1) == 1 {
                    q = q.add(addend, d);
                }
                addend = addend.double();
            }
        }
        q
    }
}

fn basepoint(d: Fe, i_const: Fe) -> ExtPoint {
    let by = Fe::from_u64(4).mul(Fe::from_u64(5).inv()).reduce_canonical();
    let y2 = by.sq();
    let u = y2.sub(Fe::ONE);
    let v = d.mul(y2).add(Fe::ONE);
    let v3 = v.sq().mul(v);
    let v7 = v3.sq().mul(v);
    let mut bx = u.mul(v3).mul(u.mul(v7).pow_p_minus_5_div_8()).reduce_canonical();
    if v.mul(bx.sq()).reduce_canonical() == u.neg().reduce_canonical() {
        bx = bx.mul(i_const).reduce_canonical();
    }
    if bx.is_odd() {
        bx = bx.neg().reduce_canonical();
    }
    ExtPoint {
        x: bx,
        y: by,
        z: Fe::ONE,
        t: bx.mul(by).reduce_canonical(),
    }
}

fn words_from_le_bytes_32(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

fn words_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn words_sub_in_place(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            a[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            a[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
}

fn scalar_reduce_mod_l(digest: &[u8; 64]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    for byte_idx in (0..64).rev() {
        let byte = digest[byte_idx];
        for bit_in_byte in (0..8).rev() {
            // rem = (rem << 1) | bit
            let c0 = rem[0] >> 63;
            let c1 = rem[1] >> 63;
            let c2 = rem[2] >> 63;
            rem[0] = (rem[0] << 1) | (((byte >> bit_in_byte) & 1) as u64);
            rem[1] = (rem[1] << 1) | c0;
            rem[2] = (rem[2] << 1) | c1;
            rem[3] = (rem[3] << 1) | c2;
            if words_ge(&rem, &L_WORDS) {
                words_sub_in_place(&mut rem, &L_WORDS);
            }
        }
    }
    rem
}

/// Strictly verify an RFC 8032 Ed25519 signature over `message`.
///
/// Matches `kintsugi.crypto_ed25519.verify_ed25519` (canonical encodings, `S < L`, non-small-order `A`).
pub fn verify_ed25519(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);

    let s_words = words_from_le_bytes_32(&s_bytes);
    if words_ge(&s_words, &L_WORDS) {
        return false;
    }

    let d = edwards_d();
    let i_const = sqrt_minus_one();
    let Some(pt_a) = ExtPoint::decompress(pubkey, d, i_const) else {
        return false;
    };
    if pt_a.is_small_order() {
        return false;
    }
    let Some(pt_r) = ExtPoint::decompress(&r_bytes, d, i_const) else {
        return false;
    };

    let mut preimage = Vec::with_capacity(64 + message.len());
    preimage.extend_from_slice(&r_bytes);
    preimage.extend_from_slice(pubkey);
    preimage.extend_from_slice(message);
    let h = sha512(&preimage);
    let k_words = scalar_reduce_mod_l(&h);

    let b_pt = basepoint(d, i_const);
    let lhs = b_pt.scalarmult_words(&s_words, d);
    let rhs = pt_r.add(pt_a.scalarmult_words(&k_words, d), d);
    if lhs.z.is_zero() || rhs.z.is_zero() {
        return false;
    }
    lhs.ct_eq(rhs)
}

/// Verify an Ed25519 signature with Kintsugi v4 domain separation (`KINTSUGI-V4:<domain>:<payload>`).
pub fn verify_ed25519_domain(
    pubkey: &[u8; 32],
    payload: &[u8],
    signature: &[u8; 64],
    domain: Option<&str>,
) -> bool {
    match domain {
        Some(dom) if !dom.is_empty() => {
            let mut framed = Vec::with_capacity(12 + dom.len() + 1 + payload.len());
            framed.extend_from_slice(b"KINTSUGI-V4:");
            framed.extend_from_slice(dom.as_bytes());
            framed.push(b':');
            framed.extend_from_slice(payload);
            verify_ed25519(pubkey, &framed, signature)
        }
        _ => verify_ed25519(pubkey, payload, signature),
    }
}

pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 32 {
        return Err(format!("Expected 32-byte hex key, got {} bytes", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_hex_64(hex_str: &str) -> Result<[u8; 64], String> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 64 {
        return Err(format!("Expected 64-byte hex signature, got {} bytes", bytes.len()));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn verify_ed25519_hex(
    pubkey_hex: &str,
    payload: &[u8],
    sig_hex: &str,
    domain: Option<&str>,
) -> Result<bool, String> {
    let pubkey = decode_hex_32(pubkey_hex.trim())?;
    let sig = decode_hex_64(sig_hex.trim())?;
    Ok(verify_ed25519_domain(&pubkey, payload, &sig, domain))
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex character 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_section_7_1_test_vectors_and_bitflip_rejection() {
        // RFC 8032 Section 7.1 Vector 1: empty message
        let pk1: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ];
        let sig1: [u8; 64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
            0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
            0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
            0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        assert!(verify_ed25519(&pk1, b"", &sig1));
        assert!(!verify_ed25519(&pk1, b"x", &sig1));

        let mut bad_sig = sig1;
        bad_sig[0] ^= 0x01;
        assert!(!verify_ed25519(&pk1, b"", &bad_sig));

        // Non-canonical S >= L must fail
        let mut s_overflow = sig1;
        s_overflow[63] |= 0x20;
        assert!(!verify_ed25519(&pk1, b"", &s_overflow));

        // RFC 8032 Section 7.1 Vector 2: 1-byte message 0x72
        let pk2: [u8; 32] = [
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
            0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
        ];
        let sig2: [u8; 64] = [
            0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
            0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
            0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
            0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
        ];
        assert!(verify_ed25519(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 Vector 3: 2-byte message 0xaf, 0x82
        let pk3: [u8; 32] = [
            0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58,
            0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25,
        ];
        let sig3: [u8; 64] = [
            0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02, 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3,
            0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44, 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
            0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90, 0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59,
            0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d, 0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a,
        ];
        assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));

        // Reject identity small-order public key
        let id_pk = ExtPoint::IDENTITY.compress();
        assert!(!verify_ed25519(&id_pk, b"", &sig1));
    }
}
