//! Multi-buffer SHA-256 / SHA-512 on x86-64: each vector lane compresses its own block, so a batch
//! of independent blocks runs with plain integer SIMD instead of the SHA extensions.
//!
//! * AVX-512: 16 SHA-256 or 8 SHA-512 blocks per call (rotates and ternary logic are single ops).
//! * AVX2: 8 SHA-256 or 4 SHA-512 blocks per call.
//!
//! On CPUs whose SHA-NI unit is slow relative to their vector units (e.g. AMD Zen 5) the AVX-512
//! SHA-256 kernel is roughly twice as fast per block as SHA-NI; SHA-512 has no other x86 kernel.

use super::consts::{K256, K512};
use core::arch::x86_64::*;

pub fn avx512_available() -> bool {
    is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("avx512bw")
}

pub fn avx2_available() -> bool {
    is_x86_feature_detected!("avx2")
}

/// The integer operations the SHA-2 rounds need, on one vector of 32- or 64-bit lanes.
///
/// `ror*::<R, L>` rotates right by `R`; `L` must be `W - R` (stable Rust cannot compute it).
trait Simd: Copy {
    unsafe fn add32(self, b: Self) -> Self;
    unsafe fn add64(self, b: Self) -> Self;
    unsafe fn splat32(x: u32) -> Self;
    unsafe fn splat64(x: u64) -> Self;
    unsafe fn xor3(self, b: Self, c: Self) -> Self;
    /// `(self & f) ^ (!self & g)`.
    unsafe fn ch(self, f: Self, g: Self) -> Self;
    /// Bitwise majority.
    unsafe fn maj(self, b: Self, c: Self) -> Self;
    unsafe fn ror32<const R: i32, const L: i32>(self) -> Self;
    unsafe fn shr32<const R: i32>(self) -> Self;
    unsafe fn ror64<const R: i32, const L: i32>(self) -> Self;
    unsafe fn shr64<const R: i32>(self) -> Self;
}

impl Simd for __m512i {
    #[inline(always)]
    unsafe fn add32(self, b: Self) -> Self {
        _mm512_add_epi32(self, b)
    }
    #[inline(always)]
    unsafe fn add64(self, b: Self) -> Self {
        _mm512_add_epi64(self, b)
    }
    #[inline(always)]
    unsafe fn splat32(x: u32) -> Self {
        _mm512_set1_epi32(x as i32)
    }
    #[inline(always)]
    unsafe fn splat64(x: u64) -> Self {
        _mm512_set1_epi64(x as i64)
    }
    #[inline(always)]
    unsafe fn xor3(self, b: Self, c: Self) -> Self {
        _mm512_ternarylogic_epi64::<0x96>(self, b, c)
    }
    #[inline(always)]
    unsafe fn ch(self, f: Self, g: Self) -> Self {
        _mm512_ternarylogic_epi64::<0xCA>(self, f, g)
    }
    #[inline(always)]
    unsafe fn maj(self, b: Self, c: Self) -> Self {
        _mm512_ternarylogic_epi64::<0xE8>(self, b, c)
    }
    #[inline(always)]
    unsafe fn ror32<const R: i32, const L: i32>(self) -> Self {
        _mm512_ror_epi32::<R>(self)
    }
    #[inline(always)]
    unsafe fn shr32<const R: i32>(self) -> Self {
        // `_mm512_srli_epi32` takes a `u32` immediate; LLVM folds this constant count into one.
        _mm512_srl_epi32(self, _mm_cvtsi32_si128(R))
    }
    #[inline(always)]
    unsafe fn ror64<const R: i32, const L: i32>(self) -> Self {
        _mm512_ror_epi64::<R>(self)
    }
    #[inline(always)]
    unsafe fn shr64<const R: i32>(self) -> Self {
        _mm512_srl_epi64(self, _mm_cvtsi32_si128(R))
    }
}

impl Simd for __m256i {
    #[inline(always)]
    unsafe fn add32(self, b: Self) -> Self {
        _mm256_add_epi32(self, b)
    }
    #[inline(always)]
    unsafe fn add64(self, b: Self) -> Self {
        _mm256_add_epi64(self, b)
    }
    #[inline(always)]
    unsafe fn splat32(x: u32) -> Self {
        _mm256_set1_epi32(x as i32)
    }
    #[inline(always)]
    unsafe fn splat64(x: u64) -> Self {
        _mm256_set1_epi64x(x as i64)
    }
    #[inline(always)]
    unsafe fn xor3(self, b: Self, c: Self) -> Self {
        _mm256_xor_si256(_mm256_xor_si256(self, b), c)
    }
    #[inline(always)]
    unsafe fn ch(self, f: Self, g: Self) -> Self {
        _mm256_xor_si256(g, _mm256_and_si256(self, _mm256_xor_si256(f, g)))
    }
    #[inline(always)]
    unsafe fn maj(self, b: Self, c: Self) -> Self {
        _mm256_or_si256(_mm256_and_si256(self, b), _mm256_and_si256(c, _mm256_or_si256(self, b)))
    }
    #[inline(always)]
    unsafe fn ror32<const R: i32, const L: i32>(self) -> Self {
        _mm256_or_si256(_mm256_srli_epi32::<R>(self), _mm256_slli_epi32::<L>(self))
    }
    #[inline(always)]
    unsafe fn shr32<const R: i32>(self) -> Self {
        _mm256_srli_epi32::<R>(self)
    }
    #[inline(always)]
    unsafe fn ror64<const R: i32, const L: i32>(self) -> Self {
        _mm256_or_si256(_mm256_srli_epi64::<R>(self), _mm256_slli_epi64::<L>(self))
    }
    #[inline(always)]
    unsafe fn shr64<const R: i32>(self) -> Self {
        _mm256_srli_epi64::<R>(self)
    }
}

/// One SHA-256 round; the caller rotates the state names. `$wk` is `W[i] + K[i]`.
macro_rules! round256 {
    ($wk:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
        let s1 = V::xor3($e.ror32::<6, 26>(), $e.ror32::<11, 21>(), $e.ror32::<25, 7>());
        let t1 = $h.add32(s1).add32($e.ch($f, $g)).add32($wk);
        let s0 = V::xor3($a.ror32::<2, 30>(), $a.ror32::<13, 19>(), $a.ror32::<22, 10>());
        $d = $d.add32(t1);
        $h = t1.add32(s0).add32($a.maj($b, $c));
    }};
}

/// Sixteen SHA-256 rounds starting at round `16 * $j`, expanding the schedule in place first
/// (except for the first sixteen).
macro_rules! sixteen256 {
    ($w:ident, $j:expr, $s:ident) => {{
        macro_rules! r {
            ($k:expr, $a2:ident, $b2:ident, $c2:ident, $d2:ident, $e2:ident, $f2:ident, $g2:ident, $h2:ident) => {{
                if $j > 0 {
                    let w15 = $w[($k + 1) % 16];
                    let w2 = $w[($k + 14) % 16];
                    let s0 = V::xor3(w15.ror32::<7, 25>(), w15.ror32::<18, 14>(), w15.shr32::<3>());
                    let s1 = V::xor3(w2.ror32::<17, 15>(), w2.ror32::<19, 13>(), w2.shr32::<10>());
                    $w[$k] = $w[$k].add32(s0).add32($w[($k + 9) % 16]).add32(s1);
                }
                let wk = $w[$k].add32(V::splat32(K256[16 * $j + $k]));
                round256!(wk, $a2, $b2, $c2, $d2, $e2, $f2, $g2, $h2);
            }};
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = $s;
        r!(0, a, b, c, d, e, f, g, h);
        r!(1, h, a, b, c, d, e, f, g);
        r!(2, g, h, a, b, c, d, e, f);
        r!(3, f, g, h, a, b, c, d, e);
        r!(4, e, f, g, h, a, b, c, d);
        r!(5, d, e, f, g, h, a, b, c);
        r!(6, c, d, e, f, g, h, a, b);
        r!(7, b, c, d, e, f, g, h, a);
        r!(8, a, b, c, d, e, f, g, h);
        r!(9, h, a, b, c, d, e, f, g);
        r!(10, g, h, a, b, c, d, e, f);
        r!(11, f, g, h, a, b, c, d, e);
        r!(12, e, f, g, h, a, b, c, d);
        r!(13, d, e, f, g, h, a, b, c);
        r!(14, c, d, e, f, g, h, a, b);
        r!(15, b, c, d, e, f, g, h, a);
        $s = [a, b, c, d, e, f, g, h];
    }};
}

/// SHA-256 compression of one block per lane: `w` holds the sixteen message words (already in
/// host order), `init` the starting state broadcast to every lane.
#[inline(always)]
unsafe fn sha256_core<V: Simd>(init: [V; 8], mut w: [V; 16]) -> [V; 8] {
    let mut s = init;
    sixteen256!(w, 0, s);
    sixteen256!(w, 1, s);
    sixteen256!(w, 2, s);
    sixteen256!(w, 3, s);
    core::array::from_fn(|i| s[i].add32(init[i]))
}

/// One SHA-512 round; the caller rotates the state names. `$wk` is `W[i] + K[i]`.
macro_rules! round512 {
    ($wk:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
        let s1 = V::xor3($e.ror64::<14, 50>(), $e.ror64::<18, 46>(), $e.ror64::<41, 23>());
        let t1 = $h.add64(s1).add64($e.ch($f, $g)).add64($wk);
        let s0 = V::xor3($a.ror64::<28, 36>(), $a.ror64::<34, 30>(), $a.ror64::<39, 25>());
        $d = $d.add64(t1);
        $h = t1.add64(s0).add64($a.maj($b, $c));
    }};
}

macro_rules! sixteen512 {
    ($w:ident, $j:expr, $s:ident) => {{
        macro_rules! r {
            ($k:expr, $a2:ident, $b2:ident, $c2:ident, $d2:ident, $e2:ident, $f2:ident, $g2:ident, $h2:ident) => {{
                if $j > 0 {
                    let w15 = $w[($k + 1) % 16];
                    let w2 = $w[($k + 14) % 16];
                    let s0 = V::xor3(w15.ror64::<1, 63>(), w15.ror64::<8, 56>(), w15.shr64::<7>());
                    let s1 = V::xor3(w2.ror64::<19, 45>(), w2.ror64::<61, 3>(), w2.shr64::<6>());
                    $w[$k] = $w[$k].add64(s0).add64($w[($k + 9) % 16]).add64(s1);
                }
                let wk = $w[$k].add64(V::splat64(K512[16 * $j + $k]));
                round512!(wk, $a2, $b2, $c2, $d2, $e2, $f2, $g2, $h2);
            }};
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = $s;
        r!(0, a, b, c, d, e, f, g, h);
        r!(1, h, a, b, c, d, e, f, g);
        r!(2, g, h, a, b, c, d, e, f);
        r!(3, f, g, h, a, b, c, d, e);
        r!(4, e, f, g, h, a, b, c, d);
        r!(5, d, e, f, g, h, a, b, c);
        r!(6, c, d, e, f, g, h, a, b);
        r!(7, b, c, d, e, f, g, h, a);
        r!(8, a, b, c, d, e, f, g, h);
        r!(9, h, a, b, c, d, e, f, g);
        r!(10, g, h, a, b, c, d, e, f);
        r!(11, f, g, h, a, b, c, d, e);
        r!(12, e, f, g, h, a, b, c, d);
        r!(13, d, e, f, g, h, a, b, c);
        r!(14, c, d, e, f, g, h, a, b);
        r!(15, b, c, d, e, f, g, h, a);
        $s = [a, b, c, d, e, f, g, h];
    }};
}

#[inline(always)]
unsafe fn sha512_core<V: Simd>(init: [V; 8], mut w: [V; 16]) -> [V; 8] {
    let mut s = init;
    sixteen512!(w, 0, s);
    sixteen512!(w, 1, s);
    sixteen512!(w, 2, s);
    sixteen512!(w, 3, s);
    sixteen512!(w, 4, s);
    core::array::from_fn(|i| s[i].add64(init[i]))
}

// ---------------------------------------------------------------------------------------------
// AVX-512 transposes.

/// Transposes four 128-bit chunks spread over `t[k], t[k + d], t[k + 2d], t[k + 3d]`: returns
/// the four vectors whose chunk `i` is chunk `c` of `t[k + i * d]`, for `c = 0, 1, 2, 3`.
#[inline(always)]
unsafe fn gather_chunks512(t0: __m512i, t1: __m512i, t2: __m512i, t3: __m512i) -> [__m512i; 4] {
    let x_lo = _mm512_shuffle_i32x4::<0x88>(t0, t1);
    let x_hi = _mm512_shuffle_i32x4::<0xDD>(t0, t1);
    let y_lo = _mm512_shuffle_i32x4::<0x88>(t2, t3);
    let y_hi = _mm512_shuffle_i32x4::<0xDD>(t2, t3);
    [
        _mm512_shuffle_i32x4::<0x88>(x_lo, y_lo),
        _mm512_shuffle_i32x4::<0x88>(x_hi, y_hi),
        _mm512_shuffle_i32x4::<0xDD>(x_lo, y_lo),
        _mm512_shuffle_i32x4::<0xDD>(x_hi, y_hi),
    ]
}

/// 16x16 transpose of 32-bit words: `out[j]` lane `i` is `r[i]` lane `j`.
#[inline(always)]
unsafe fn transpose16x32(r: [__m512i; 16]) -> [__m512i; 16] {
    let mut t = [_mm512_setzero_si512(); 16];
    for i in 0..8 {
        t[2 * i] = _mm512_unpacklo_epi32(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = _mm512_unpackhi_epi32(r[2 * i], r[2 * i + 1]);
    }
    // u[4i + k] chunk c = column 4c + k, rows 4i..4i + 3.
    let mut u = [_mm512_setzero_si512(); 16];
    for i in 0..4 {
        u[4 * i] = _mm512_unpacklo_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 1] = _mm512_unpackhi_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 2] = _mm512_unpacklo_epi64(t[4 * i + 1], t[4 * i + 3]);
        u[4 * i + 3] = _mm512_unpackhi_epi64(t[4 * i + 1], t[4 * i + 3]);
    }
    let mut out = [_mm512_setzero_si512(); 16];
    for k in 0..4 {
        let cols = gather_chunks512(u[k], u[4 + k], u[8 + k], u[12 + k]);
        for c in 0..4 {
            out[4 * c + k] = cols[c];
        }
    }
    out
}

/// 8x8 transpose of 64-bit words: `out[j]` lane `i` is `r[i]` lane `j`.
#[inline(always)]
unsafe fn transpose8x64(r: [__m512i; 8]) -> [__m512i; 8] {
    // t[2i + k] chunk c = column 2c + k, rows 2i, 2i + 1.
    let mut t = [_mm512_setzero_si512(); 8];
    for i in 0..4 {
        t[2 * i] = _mm512_unpacklo_epi64(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = _mm512_unpackhi_epi64(r[2 * i], r[2 * i + 1]);
    }
    let mut out = [_mm512_setzero_si512(); 8];
    for k in 0..2 {
        let cols = gather_chunks512(t[k], t[2 + k], t[4 + k], t[6 + k]);
        for c in 0..4 {
            out[2 * c + k] = cols[c];
        }
    }
    out
}

/// Byte-swap mask turning big-endian 32-bit words into host order, per 128-bit chunk.
#[inline(always)]
unsafe fn bswap32_mask512() -> __m512i {
    _mm512_broadcast_i32x4(_mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203))
}

#[inline(always)]
unsafe fn bswap64_mask512() -> __m512i {
    _mm512_broadcast_i32x4(_mm_set_epi64x(0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607))
}

/// Sixteen SHA-256 blocks; `blocks` and `out` hold exactly 16 entries. Every block starts from
/// `*init`, or with `EACH` block `i` starts from `*init.add(i)` (which may alias `out`).
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn sha256_x16<const EACH: bool>(init: *const [u32; 8], blocks: *const [u8; 64], out: *mut [u32; 8]) {
    let mask = bswap32_mask512();
    let rows: [__m512i; 16] =
        core::array::from_fn(|i| _mm512_shuffle_epi8(_mm512_loadu_si512(blocks.add(i) as *const _), mask));
    let w = transpose16x32(rows);
    let st: [__m512i; 8] = if EACH {
        let t = transpose16x32(core::array::from_fn(|i| {
            _mm512_zextsi256_si512(_mm256_loadu_si256(init.add(i) as *const _))
        }));
        core::array::from_fn(|i| t[i])
    } else {
        core::array::from_fn(|i| _mm512_set1_epi32((*init)[i] as i32))
    };
    let s = sha256_core(st, w);
    // Transpose the 8 state vectors (rows) into 16 outputs of 8 words. Stage 1-2 of the 16x16
    // transpose on 8 rows leaves u[4i + k] chunk c = column 4c + k, state words 4i..4i + 3.
    let mut t = [_mm512_setzero_si512(); 8];
    for i in 0..4 {
        t[2 * i] = _mm512_unpacklo_epi32(s[2 * i], s[2 * i + 1]);
        t[2 * i + 1] = _mm512_unpackhi_epi32(s[2 * i], s[2 * i + 1]);
    }
    let mut u = [_mm512_setzero_si512(); 8];
    for i in 0..2 {
        u[4 * i] = _mm512_unpacklo_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 1] = _mm512_unpackhi_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 2] = _mm512_unpacklo_epi64(t[4 * i + 1], t[4 * i + 3]);
        u[4 * i + 3] = _mm512_unpackhi_epi64(t[4 * i + 1], t[4 * i + 3]);
    }
    // Pair chunk c of u[k] (words 0-3) with chunk c of u[4 + k] (words 4-7).
    let lo = _mm512_set_epi64(11, 10, 3, 2, 9, 8, 1, 0);
    let hi = _mm512_set_epi64(15, 14, 7, 6, 13, 12, 5, 4);
    for k in 0..4 {
        let z0 = _mm512_permutex2var_epi64(u[k], lo, u[4 + k]);
        let z1 = _mm512_permutex2var_epi64(u[k], hi, u[4 + k]);
        _mm256_storeu_si256(out.add(k) as *mut __m256i, _mm512_castsi512_si256(z0));
        _mm256_storeu_si256(out.add(4 + k) as *mut __m256i, _mm512_extracti64x4_epi64::<1>(z0));
        _mm256_storeu_si256(out.add(8 + k) as *mut __m256i, _mm512_castsi512_si256(z1));
        _mm256_storeu_si256(out.add(12 + k) as *mut __m256i, _mm512_extracti64x4_epi64::<1>(z1));
    }
}

/// Eight SHA-512 blocks; `init` as for [`sha256_x16`].
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn sha512_x8<const EACH: bool>(init: *const [u64; 8], blocks: *const [u8; 128], out: *mut [u64; 8]) {
    let mask = bswap64_mask512();
    let half = |h: usize| -> [__m512i; 8] {
        transpose8x64(core::array::from_fn(|i| {
            _mm512_shuffle_epi8(_mm512_loadu_si512((blocks.add(i) as *const u8).add(64 * h) as *const _), mask)
        }))
    };
    let (w0, w1) = (half(0), half(1));
    let w: [__m512i; 16] = core::array::from_fn(|i| if i < 8 { w0[i] } else { w1[i - 8] });
    let st: [__m512i; 8] = if EACH {
        transpose8x64(core::array::from_fn(|i| _mm512_loadu_si512(init.add(i) as *const _)))
    } else {
        core::array::from_fn(|i| _mm512_set1_epi64((*init)[i] as i64))
    };
    let s = transpose8x64(sha512_core(st, w));
    for (i, v) in s.iter().enumerate() {
        _mm512_storeu_si512(out.add(i) as *mut _, *v);
    }
}

// ---------------------------------------------------------------------------------------------
// AVX2 transposes.

/// 8x8 transpose of 32-bit words.
#[inline(always)]
unsafe fn transpose8x32(r: [__m256i; 8]) -> [__m256i; 8] {
    let mut t = [_mm256_setzero_si256(); 8];
    for i in 0..4 {
        t[2 * i] = _mm256_unpacklo_epi32(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = _mm256_unpackhi_epi32(r[2 * i], r[2 * i + 1]);
    }
    // u[4i + k] 128-bit half c = column 4c + k, rows 4i..4i + 3.
    let mut u = [_mm256_setzero_si256(); 8];
    for i in 0..2 {
        u[4 * i] = _mm256_unpacklo_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 1] = _mm256_unpackhi_epi64(t[4 * i], t[4 * i + 2]);
        u[4 * i + 2] = _mm256_unpacklo_epi64(t[4 * i + 1], t[4 * i + 3]);
        u[4 * i + 3] = _mm256_unpackhi_epi64(t[4 * i + 1], t[4 * i + 3]);
    }
    let mut out = [_mm256_setzero_si256(); 8];
    for k in 0..4 {
        out[k] = _mm256_permute2x128_si256::<0x20>(u[k], u[4 + k]);
        out[4 + k] = _mm256_permute2x128_si256::<0x31>(u[k], u[4 + k]);
    }
    out
}

/// 4x4 transpose of 64-bit words.
#[inline(always)]
unsafe fn transpose4x64(r: [__m256i; 4]) -> [__m256i; 4] {
    let t0 = _mm256_unpacklo_epi64(r[0], r[1]);
    let t1 = _mm256_unpackhi_epi64(r[0], r[1]);
    let t2 = _mm256_unpacklo_epi64(r[2], r[3]);
    let t3 = _mm256_unpackhi_epi64(r[2], r[3]);
    [
        _mm256_permute2x128_si256::<0x20>(t0, t2),
        _mm256_permute2x128_si256::<0x20>(t1, t3),
        _mm256_permute2x128_si256::<0x31>(t0, t2),
        _mm256_permute2x128_si256::<0x31>(t1, t3),
    ]
}

/// Eight SHA-256 blocks; `init` as for [`sha256_x16`].
#[target_feature(enable = "avx2")]
unsafe fn sha256_x8<const EACH: bool>(init: *const [u32; 8], blocks: *const [u8; 64], out: *mut [u32; 8]) {
    let mask = _mm256_broadcastsi128_si256(_mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203));
    let half = |h: usize| -> [__m256i; 8] {
        transpose8x32(core::array::from_fn(|i| {
            _mm256_shuffle_epi8(_mm256_loadu_si256((blocks.add(i) as *const u8).add(32 * h) as *const _), mask)
        }))
    };
    let (w0, w1) = (half(0), half(1));
    let w: [__m256i; 16] = core::array::from_fn(|i| if i < 8 { w0[i] } else { w1[i - 8] });
    let st: [__m256i; 8] = if EACH {
        transpose8x32(core::array::from_fn(|i| _mm256_loadu_si256(init.add(i) as *const _)))
    } else {
        core::array::from_fn(|i| _mm256_set1_epi32((*init)[i] as i32))
    };
    let s = transpose8x32(sha256_core(st, w));
    for (i, v) in s.iter().enumerate() {
        _mm256_storeu_si256(out.add(i) as *mut __m256i, *v);
    }
}

/// Four SHA-512 blocks; `init` as for [`sha256_x16`].
#[target_feature(enable = "avx2")]
unsafe fn sha512_x4<const EACH: bool>(init: *const [u64; 8], blocks: *const [u8; 128], out: *mut [u64; 8]) {
    let mask = _mm256_broadcastsi128_si256(_mm_set_epi64x(0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607));
    let mut w = [_mm256_setzero_si256(); 16];
    for q in 0..4 {
        let t = transpose4x64(core::array::from_fn(|i| {
            _mm256_shuffle_epi8(_mm256_loadu_si256((blocks.add(i) as *const u8).add(32 * q) as *const _), mask)
        }));
        w[4 * q..4 * q + 4].copy_from_slice(&t);
    }
    let st: [__m256i; 8] = if EACH {
        let half = |h: usize| {
            transpose4x64(core::array::from_fn(|i| {
                _mm256_loadu_si256((init.add(i) as *const u64).add(4 * h) as *const _)
            }))
        };
        let (lo, hi) = (half(0), half(1));
        core::array::from_fn(|i| if i < 4 { lo[i] } else { hi[i - 4] })
    } else {
        core::array::from_fn(|i| _mm256_set1_epi64x((*init)[i] as i64))
    };
    let s = sha512_core(st, w);
    for h in 0..2 {
        let t = transpose4x64([s[4 * h], s[4 * h + 1], s[4 * h + 2], s[4 * h + 3]]);
        for (i, v) in t.iter().enumerate() {
            _mm256_storeu_si256((out.add(i) as *mut u64).add(4 * h) as *mut __m256i, *v);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Batch drivers.

/// A multi-buffer kernel: `L` blocks, starting states as described at [`sha256_x16`].
type Kernel<T, const NB: usize> = unsafe fn(*const [T; 8], *const [u8; NB], *mut [T; 8]);

/// Where the starting states come from.
#[derive(Clone, Copy)]
pub enum Init<'a, T> {
    /// Every block starts from the same state; results go to a separate output.
    Same(&'a [T; 8]),
    /// Block `i` is compressed into the output state `i` (independent chains).
    Each,
}

/// Runs `kernel` over every full group of `L` blocks, then over the tail padded to a full group
/// unless it is shorter than `pad_min` (which is then left to the caller). Returns the number of
/// blocks done.
#[inline(always)]
unsafe fn drive<T: crate::secret::Plain + Default, const NB: usize, const L: usize>(
    init: Init<'_, T>,
    blocks: &[[u8; NB]],
    out: &mut [[T; 8]],
    pad_min: usize,
    same: Kernel<T, NB>,
    each: Kernel<T, NB>,
) -> usize {
    debug_assert_eq!(blocks.len(), out.len());
    let run = |b: *const [u8; NB], o: *mut [T; 8]| match init {
        Init::Same(s) => same(s, b, o),
        Init::Each => each(o, b, o),
    };
    let groups = blocks.len() / L;
    for g in 0..groups {
        run(blocks.as_ptr().add(g * L), out.as_mut_ptr().add(g * L));
    }
    let done = groups * L;
    let n = blocks.len() - done;
    if n == 0 || n < pad_min {
        return done;
    }
    let mut b = [[0u8; NB]; L];
    let mut o = [[T::default(); 8]; L];
    b[..n].copy_from_slice(&blocks[done..]);
    o[..n].copy_from_slice(&out[done..]);
    run(b.as_ptr(), o.as_mut_ptr());
    out[done..].copy_from_slice(&o[..n]);
    // The padded copies may hold secret blocks (`PRF` inputs, chain values) and their digests.
    crate::secret::wipe_nodes(&mut b);
    crate::secret::wipe_nodes(&mut o);
    blocks.len()
}

/// Smallest tail worth padding to a full AVX-512 SHA-256 group instead of using SHA-NI.
pub const PAD_MIN_X16: usize = 11;
/// Smallest tail worth padding to a full AVX2 SHA-256 group instead of using SHA-NI.
pub const PAD_MIN_X8: usize = 4;

/// SHA-256 of every block, 16 at a time. A tail shorter than `pad_min` is left undone; returns
/// the number of blocks done.
///
/// Safety: caller must have checked [`avx512_available`].
pub unsafe fn compress256_avx512(
    init: Init<'_, u32>,
    blocks: &[[u8; 64]],
    out: &mut [[u32; 8]],
    pad_min: usize,
) -> usize {
    drive::<_, 64, 16>(init, blocks, out, pad_min, sha256_x16::<false>, sha256_x16::<true>)
}

/// Safety: caller must have checked [`avx2_available`].
pub unsafe fn compress256_avx2(
    init: Init<'_, u32>,
    blocks: &[[u8; 64]],
    out: &mut [[u32; 8]],
    pad_min: usize,
) -> usize {
    drive::<_, 64, 8>(init, blocks, out, pad_min, sha256_x8::<false>, sha256_x8::<true>)
}

/// SHA-512 of every block, 8 at a time (the tail is always padded).
///
/// Safety: caller must have checked [`avx512_available`].
pub unsafe fn compress512_avx512(init: Init<'_, u64>, blocks: &[[u8; 128]], out: &mut [[u64; 8]]) {
    drive::<_, 128, 8>(init, blocks, out, 0, sha512_x8::<false>, sha512_x8::<true>);
}

/// Safety: caller must have checked [`avx2_available`].
pub unsafe fn compress512_avx2(init: Init<'_, u64>, blocks: &[[u8; 128]], out: &mut [[u64; 8]]) {
    drive::<_, 128, 4>(init, blocks, out, 0, sha512_x4::<false>, sha512_x4::<true>);
}
