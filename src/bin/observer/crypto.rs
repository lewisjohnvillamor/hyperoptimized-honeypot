//! The cryptography an SSH server needs: SHA-512, X25519, Ed25519, ChaCha20-Poly1305
//! and AES in counter and GCM mode.
//!
//! WHAT THIS IS FOR: letting a decoy complete a handshake with whoever is attacking
//! it. The key it protects belongs to the decoy and the only traffic is the
//! attacker's own, so this code aims to be short, correct and memory-safe. It is
//! NOT hardened against timing attacks. Do not reuse it to protect anything real.
//! Tested against the published vectors and, in the integration tests, OpenSSH.

const K512: [u64; 80] = [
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
const H512: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];
/// 2d, where d is the Edwards curve constant.
const D2: Field = Field([0x69b9426b2f159, 0x35050762add7a, 0x3cf44c0038052, 0x6738cc7407977, 0x2406d9dc56dff]);
const BASE_X: Field = Field([0x62d608f25d51a, 0x412a4b4f6592a, 0x75b7171a4b31d, 0x1ff60527118fe, 0x216936d3cd6e5]);
const BASE_Y: Field = Field([0x6666666666658, 0x4cccccccccccc, 0x1999999999999, 0x3333333333333, 0x6666666666666]);
/// The order of the base point, little-endian words.
const ORDER: [u64; 4] = [0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0, 0x1000000000000000];

pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut message: Vec<u8> = parts.concat();
    let bits = (message.len() as u128) * 8;
    message.push(0x80);
    message.resize((message.len() + 16).next_multiple_of(128) - 16, 0);
    message.extend_from_slice(&bits.to_be_bytes());
    let mut state = H512;
    for block in message.chunks_exact(128) {
        let mut w = [0u64; 80];
        for (word, bytes) in w.iter_mut().zip(block.chunks_exact(8)) {
            *word = u64::from_be_bytes(bytes.try_into().unwrap_or_default());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K512[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 64];
    for (bytes, word) in out.chunks_exact_mut(8).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut pad = [0u8; 128];
    pad[..key.len().min(128)].copy_from_slice(&key[..key.len().min(128)]); // SSH keys are 64 bytes
    let inner = sha512(&[&pad.map(|b| b ^ 0x36), message]);
    sha512(&[&pad.map(|b| b ^ 0x5c), &inner])
}

// ---- arithmetic modulo 2^255 - 19, five 51-bit limbs ------------------------

#[derive(Clone, Copy)]
struct Field([u64; 5]);
const MASK: u64 = (1 << 51) - 1;
const ONE: Field = Field([1, 0, 0, 0, 0]);

impl Field {
    fn read(bytes: &[u8; 32]) -> Self {
        let bits = |at: usize| (0..8).fold(0u64, |v, i| v | (u64::from(*bytes.get(at / 8 + i).unwrap_or(&0)) << (8 * i))) >> (at % 8) & MASK;
        Field([bits(0), bits(51), bits(102), bits(153), bits(204)])
    }
    fn carry(self) -> Self {
        let mut l = self.0;
        for i in 0..5 {
            let over = l[i] >> 51;
            l[i] &= MASK;
            l[(i + 1) % 5] += if i == 4 { over * 19 } else { over };
        }
        Field(l)
    }
    fn add(self, o: Self) -> Self {
        Field(std::array::from_fn(|i| self.0[i] + o.0[i])).carry()
    }
    fn sub(self, o: Self) -> Self {
        // Add 4p first, so that no limb goes below zero.
        Field(std::array::from_fn(|i| self.0[i] + 4 * if i == 0 { MASK - 18 } else { MASK } - o.0[i])).carry()
    }
    fn mul(self, o: Self) -> Self {
        let (a, b) = (self.0, o.0);
        let mut sum = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let factor = if i + j >= 5 { 19 } else { 1 };
                sum[(i + j) % 5] += u128::from(a[i]) * u128::from(b[j] * factor);
            }
        }
        let mut out = [0u64; 5];
        let mut over = 0u128;
        for i in 0..5 {
            let v = sum[i] + over;
            out[i] = v as u64 & MASK;
            over = v >> 51;
        }
        let low = u128::from(out[0]) + over * 19;
        out[0] = low as u64 & MASK;
        out[1] += (low >> 51) as u64;
        Field(out)
    }
    /// The inverse, as the (p-2)th power.
    fn invert(self) -> Self {
        let mut out = ONE;
        for bit in (0..255).rev() {
            out = out.mul(out);
            if bit != 2 && bit != 4 {
                out = out.mul(self); // p-2 has every bit set but 2 and 4
            }
        }
        out
    }
    fn write(self) -> [u8; 32] {
        let mut l = self.carry().carry().0;
        // Subtract p if the value is not below it.
        let mut q = (l[0] + 19) >> 51;
        for limb in &l[1..] {
            q = (limb + q) >> 51;
        }
        l[0] += 19 * q;
        for i in 0..4 {
            l[i + 1] += l[i] >> 51;
            l[i] &= MASK;
        }
        l[4] &= MASK;
        let words = [l[0] | l[1] << 51, l[1] >> 13 | l[2] << 38, l[2] >> 26 | l[3] << 25, l[3] >> 39 | l[4] << 12];
        let mut out = [0; 32];
        for (bytes, word) in out.chunks_exact_mut(8).zip(words) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Diffie-Hellman on Curve25519 (RFC 7748).
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] = k[31] & 127 | 64;
    let x1 = Field::read(point);
    let (mut x2, mut z2, mut x3, mut z3) = (ONE, Field([0; 5]), x1, ONE);
    let mut swapped = false;
    for bit in (0..255).rev() {
        let set = k[bit / 8] >> (bit % 8) & 1 == 1;
        if set != swapped {
            (x2, x3, z2, z3) = (x3, x2, z3, z2);
        }
        swapped = set;
        let (a, b, c, d) = (x2.add(z2), x2.sub(z2), x3.add(z3), x3.sub(z3));
        let (aa, bb, da, cb) = (a.mul(a), b.mul(b), d.mul(a), c.mul(b));
        let e = aa.sub(bb);
        let (sum, difference) = (da.add(cb), da.sub(cb));
        x3 = sum.mul(sum);
        z3 = x1.mul(difference.mul(difference));
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(Field([121_665, 0, 0, 0, 0]).mul(e)));
    }
    if swapped {
        (x2, z2) = (x3, z3);
    }
    x2.mul(z2.invert()).write()
}

// ---- Ed25519 (RFC 8032) -----------------------------------------------------

#[derive(Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
    t: Field,
}

impl Point {
    fn add(self, o: Self) -> Self {
        let a = self.y.sub(self.x).mul(o.y.sub(o.x));
        let b = self.y.add(self.x).mul(o.y.add(o.x));
        let c = self.t.mul(D2).mul(o.t);
        let zz = self.z.mul(o.z);
        let d = zz.add(zz);
        let (e, f, g, h) = (b.sub(a), d.sub(c), d.add(c), b.add(a));
        Point { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }
    /// `scalar` times the base point, in its encoded form.
    fn base_times(scalar: &[u8; 32]) -> [u8; 32] {
        let base = Point { x: BASE_X, y: BASE_Y, z: ONE, t: BASE_X.mul(BASE_Y) };
        let mut sum = Point { x: Field([0; 5]), y: ONE, z: ONE, t: Field([0; 5]) };
        for bit in (0..256).rev() {
            sum = sum.add(sum);
            if scalar[bit / 8] >> (bit % 8) & 1 == 1 {
                sum = sum.add(base);
            }
        }
        let inverse = sum.z.invert();
        let mut out = sum.y.mul(inverse).write();
        out[31] |= sum.x.mul(inverse).write()[0] << 7;
        out
    }
}

/// A little-endian number of up to 64 bytes, modulo the order of the base point.
fn modulo_order(value: &[u8]) -> [u8; 32] {
    let mut r = [0u64; 4];
    for bit in (0..value.len() * 8).rev() {
        // Double, bring in the next bit, and subtract the order once if it fits.
        for i in (0..4).rev() {
            r[i] = r[i] << 1 | if i > 0 { r[i - 1] >> 63 } else { u64::from(value[bit / 8] >> (bit % 8) & 1) };
        }
        let (mut less, mut borrow) = ([0u64; 4], false);
        for i in 0..4 {
            let (v, b1) = r[i].overflowing_sub(ORDER[i]);
            let (v, b2) = v.overflowing_sub(u64::from(borrow));
            (less[i], borrow) = (v, b1 || b2);
        }
        if !borrow {
            r = less;
        }
    }
    let mut out = [0; 32];
    for (bytes, word) in out.chunks_exact_mut(8).zip(r) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub struct SigningKey {
    scalar: [u8; 32],
    prefix: [u8; 32],
    pub public: [u8; 32],
}

impl SigningKey {
    pub fn new(seed: &[u8; 32]) -> Self {
        let hash = sha512(&[seed]);
        let (mut scalar, mut prefix) = ([0; 32], [0; 32]);
        scalar.copy_from_slice(&hash[..32]);
        prefix.copy_from_slice(&hash[32..]);
        scalar[0] &= 248;
        scalar[31] = scalar[31] & 127 | 64;
        Self { scalar, prefix, public: Point::base_times(&scalar) }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let r = modulo_order(&sha512(&[&self.prefix, message]));
        let point = Point::base_times(&r);
        let k = modulo_order(&sha512(&[&point, &self.public, message]));
        // r + k * scalar, as a 64-byte number.
        let mut sum = [0u32; 64];
        for i in 0..32 {
            sum[i] += u32::from(r[i]);
            for j in 0..32 {
                sum[i + j] += u32::from(k[i]) * u32::from(self.scalar[j]);
            }
        }
        let mut wide = [0u8; 64];
        let mut carry = 0;
        for (byte, column) in wide.iter_mut().zip(sum) {
            let v = column + carry;
            *byte = v as u8;
            carry = v >> 8;
        }
        let mut out = [0; 64];
        out[..32].copy_from_slice(&point);
        out[32..].copy_from_slice(&modulo_order(&wide));
        out
    }
}

// ---- ChaCha20-Poly1305, as SSH uses it --------------------------------------

/// XOR `data` with the ChaCha20 stream (64-bit counter and nonce), from block `counter`.
pub fn chacha20(key: &[u8; 32], nonce: u64, mut counter: u64, data: &mut [u8]) {
    let word = |at: usize| u32::from_le_bytes([key[at], key[at + 1], key[at + 2], key[at + 3]]);
    // SSH's nonce is the packet number in big-endian order.
    let n = nonce.to_be_bytes();
    let n = [u32::from_le_bytes([n[0], n[1], n[2], n[3]]), u32::from_le_bytes([n[4], n[5], n[6], n[7]])];
    for chunk in data.chunks_mut(64) {
        let start = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574, word(0), word(4), word(8), word(12), word(16), word(20), word(24), word(28), counter as u32, (counter >> 32) as u32, n[0], n[1]];
        let mut s = start;
        for _ in 0..10 {
            for [a, b, c, d] in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]] {
                for (r1, r2) in [(16, 12), (8, 7)] {
                    s[a] = s[a].wrapping_add(s[b]);
                    s[d] = (s[d] ^ s[a]).rotate_left(r1);
                    s[c] = s[c].wrapping_add(s[d]);
                    s[b] = (s[b] ^ s[c]).rotate_left(r2);
                }
            }
        }
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte ^= s[i / 4].wrapping_add(start[i / 4]).to_le_bytes()[i % 4];
        }
        counter += 1;
    }
}

pub fn poly1305(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let word = |b: &[u8], at: usize| u64::from(u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]));
    const M: u64 = (1 << 26) - 1;
    let split = |b: &[u8]| [word(b, 0) & M, word(b, 3) >> 2 & M, word(b, 6) >> 4 & M, word(b, 9) >> 6 & M, word(b, 12) >> 8];
    let mut clamped = [0u8; 16];
    clamped.copy_from_slice(&key[..16]);
    for i in [3, 7, 11, 15] {
        clamped[i] &= 15;
    }
    for i in [4, 8, 12] {
        clamped[i] &= 252;
    }
    let r = split(&clamped);
    let mut h = [0u64; 5];
    for chunk in message.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        let m = split(&block[..16]);
        for i in 0..5 {
            h[i] += m[i];
        }
        h[4] += u64::from(block[16]) << 24;
        let mut sum = [0u64; 5];
        for i in 0..5 {
            for j in 0..5 {
                sum[(i + j) % 5] += h[i] * r[j] * if i + j >= 5 { 5 } else { 1 };
            }
        }
        let mut over = 0;
        for i in 0..5 {
            let v = sum[i] + over;
            h[i] = v & M;
            over = v >> 26;
        }
        h[0] += over * 5;
        h[1] += h[0] >> 26;
        h[0] &= M;
    }
    for _ in 0..2 {
        for i in 0..5 {
            let over = h[i] >> 26;
            h[i] &= M;
            h[(i + 1) % 5] += if i == 4 { over * 5 } else { over };
        }
    }
    // Subtract 2^130 - 5 if the value is not below it.
    let mut over = 5;
    let mut g = h;
    for limb in &mut g {
        let v = *limb + over;
        *limb = v & M;
        over = v >> 26;
    }
    if over == 1 {
        h = g;
    }
    let value = (0..5).fold(0u128, |v, i| v.wrapping_add(u128::from(h[i]).checked_shl(26 * i as u32).unwrap_or(0)));
    let mut pad = [0u8; 16];
    pad.copy_from_slice(&key[16..]);
    value.wrapping_add(u128::from_le_bytes(pad)).to_le_bytes()
}

// ---- AES --------------------------------------------------------------------

const fn double(b: u8) -> u8 {
    b << 1 ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

const SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p ^= double(p); // times 3
        q ^= q << 1; // divided by 3
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 9;
        }
        table[p as usize] = 0x63 ^ q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        if p == 1 {
            break;
        }
    }
    table[0] = 0x63;
    table
};

pub struct Aes(Vec<[u8; 16]>);

impl Aes {
    /// `key` is 16, 24 or 32 bytes.
    pub fn new(key: &[u8]) -> Self {
        let n = key.len() / 4;
        let mut w: Vec<[u8; 4]> = key.chunks_exact(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut round = 1u8;
        for i in n..4 * (n + 7) {
            let mut t = w[i - 1];
            if i % n == 0 {
                t = [SBOX[t[1] as usize] ^ round, SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
                round = double(round);
            } else if n > 6 && i % n == 4 {
                t = t.map(|b| SBOX[b as usize]);
            }
            w.push(std::array::from_fn(|k| w[i - n][k] ^ t[k]));
        }
        Aes(w.chunks_exact(4).map(|c| std::array::from_fn(|i| c[i / 4][i % 4])).collect())
    }

    fn encrypt(&self, mut s: [u8; 16]) -> [u8; 16] {
        let last = self.0.len() - 1;
        for (round, key) in self.0.iter().enumerate() {
            if round > 0 {
                s = std::array::from_fn(|i| SBOX[s[(i + i % 4 * 4) % 16] as usize]);
                if round < last {
                    for c in s.chunks_exact_mut(4) {
                        let all = c[0] ^ c[1] ^ c[2] ^ c[3];
                        let first = c[0];
                        for i in 0..4 {
                            let next = if i == 3 { first } else { c[i + 1] };
                            c[i] ^= all ^ double(c[i] ^ next);
                        }
                    }
                }
            }
            for i in 0..16 {
                s[i] ^= key[i];
            }
        }
        s
    }

    /// Counter mode, starting at block `counter`.
    pub fn ctr(&self, mut counter: u128, data: &mut [u8]) {
        for chunk in data.chunks_mut(16) {
            for (byte, stream) in chunk.iter_mut().zip(self.encrypt(counter.to_be_bytes())) {
                *byte ^= stream;
            }
            counter = counter.wrapping_add(1);
        }
    }

    /// The GCM tag over additional data and ciphertext.
    pub fn gcm_tag(&self, iv: u128, extra: &[u8], sealed: &[u8]) -> [u8; 16] {
        let h = u128::from_be_bytes(self.encrypt([0; 16]));
        let mut y = 0u128;
        let mut mix = |block: &[u8]| {
            let mut padded = [0; 16];
            padded[..block.len()].copy_from_slice(block);
            y ^= u128::from_be_bytes(padded);
            let (mut z, mut v) = (0, h);
            for bit in (0..128).rev() {
                if y >> bit & 1 == 1 {
                    z ^= v;
                }
                v = v >> 1 ^ if v & 1 == 1 { 0xe1 << 120 } else { 0 };
            }
            y = z;
        };
        extra.chunks(16).for_each(&mut mix);
        sealed.chunks(16).for_each(&mut mix);
        mix(&(((extra.len() as u128 * 8) << 64) | (sealed.len() as u128 * 8)).to_be_bytes());
        (y ^ u128::from_be_bytes(self.encrypt(iv.to_be_bytes()))).to_be_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }
    fn h32(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    #[test]
    fn sha512_fips_180() {
        assert_eq!(sha512(&[b"a", b"bc"]).to_vec(), hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
        for n in 105..140 {
            assert_eq!(sha512(&[&vec![7; n]]), sha512(&[&vec![7; n - 100], &[7; 100]]));
        }
    }

    #[test]
    fn x25519_rfc_7748() {
        let shared = x25519(&h32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), &h32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        assert_eq!(shared, h32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
        let mut base = [0; 32];
        base[0] = 9;
        let (mut k, mut u) = (base, base);
        for _ in 0..1000 {
            (k, u) = (x25519(&k, &u), k);
        }
        assert_eq!(k, h32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    }

    #[test]
    fn ed25519_rfc_8032() {
        let key = SigningKey::new(&h32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"));
        assert_eq!(key.public, h32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
        assert_eq!(key.sign(&[0x72]).to_vec(), hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"));
    }

    #[test]
    fn poly1305_rfc_8439() {
        assert_eq!(poly1305(&h32("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"), b"Cryptographic Forum Research Group").to_vec(), hex("a8061dc1305136c6c22b8baf0c0127a9"));
        // A sum that lands exactly on the modulus, and one just past it.
        let mut key = [0; 32];
        key[0] = 2;
        assert_eq!(poly1305(&key, &[0xff; 16])[0], 3);
    }

    #[test]
    fn chacha20_zero_vector() {
        let mut data = [0; 32];
        chacha20(&[0; 32], 0, 0, &mut data);
        assert_eq!(data, h32("76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"));
    }

    #[test]
    fn aes_fips_197_and_gcm() {
        let block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let key: Vec<u8> = (0..32).collect();
        for (length, expected) in [(16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (24, "dda97ca4864cdfe06eaf70a0ec0d7191"), (32, "8ea2b7ca516745bfeafc49904b496089")] {
            assert_eq!(Aes::new(&key[..length]).encrypt(block).to_vec(), hex(expected));
        }
        // GCM specification, test cases 1 and 2.
        let aes = Aes::new(&[0; 16]);
        assert_eq!(aes.gcm_tag(1, b"", b"").to_vec(), hex("58e2fccefa7e3061367f1d57a4e7455a"));
        let mut data = [0; 16];
        aes.ctr(2, &mut data);
        assert_eq!(data.to_vec(), hex("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(aes.gcm_tag(1, b"", &data).to_vec(), hex("ab6e47d42cec13bdf53a67b21257bddf"));
    }
}
