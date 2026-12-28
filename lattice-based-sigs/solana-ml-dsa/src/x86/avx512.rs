//! The AVX-512 path: sixteen coefficients per register.
//!
//! The whole polynomial fits in sixteen of the 32 registers, so each transform loads it once and
//! stores it once. The first four layers pair registers; the last four pair coefficients inside
//! a register, and run on two registers at a time rearranged (see [`super::layout`]) so that the
//! pairs line up across them. Each rearrangement is one two-source permutation per register.

use {
    super::{lane_table, layout, Broadcast, Constant, LaneTwiddles, FORWARD_BROADCAST, INVERSE_BROADCAST, LAST, SCALE},
    crate::{
        field::{Q, QINV},
        ntt::{INVERSE_ZETAS, ZETAS},
        poly::Poly,
    },
    core::arch::x86_64::*,
};

static FORWARD_LANES: [[LaneTwiddles<16>; 4]; 8] = lane_table(&ZETAS);
static INVERSE_LANES: [[LaneTwiddles<16>; 4]; 8] = lane_table(&INVERSE_ZETAS);

/// The indices of `vpermt2d` that take two registers from the layout of distance `from` to the
/// layout of distance `to`; 32 stands for the natural order.
#[repr(C, align(64))]
struct Permutation([[i32; 16]; 2]);

const fn permutation(from: usize, to: usize) -> Permutation {
    let (from, to) = (layout::<16>(from), layout::<16>(to));
    let mut out = [[0; 16]; 2];
    let mut r = 0;
    while r < 2 {
        let mut i = 0;
        while i < 16 {
            // Where the coefficient wanted here is now: index 16 and up is the second register.
            let mut at = 0;
            while from[at / 16][at % 16] != to[r][i] {
                at += 1;
            }
            out[r][i] = at as i32;
            i += 1;
        }
        r += 1;
    }
    Permutation(out)
}

/// The rearrangements of the forward transform, in order, then those of the inverse.
static FORWARD_STEPS: [Permutation; 5] =
    [permutation(32, 8), permutation(8, 4), permutation(4, 2), permutation(2, 1), permutation(1, 32)];
static INVERSE_STEPS: [Permutation; 5] =
    [permutation(32, 1), permutation(1, 2), permutation(2, 4), permutation(4, 8), permutation(8, 32)];

/// A constant to multiply by, per lane: `m` and `m Q^-1`, read from the even lanes, then the same
/// for the odd lanes, moved down one lane.
struct Twiddle {
    m: __m512i,
    m_qinv: __m512i,
    m_odd: __m512i,
    m_qinv_odd: __m512i,
}

#[inline(always)]
unsafe fn splat(c: Constant) -> Twiddle {
    let (m, m_qinv) = (_mm512_set1_epi32(c.m), _mm512_set1_epi32(c.m_qinv));
    Twiddle { m, m_qinv, m_odd: m, m_qinv_odd: m_qinv }
}

/// The twiddle `k` of `table`, the same in every lane.
#[inline(always)]
unsafe fn broadcast(table: &Broadcast, k: usize) -> Twiddle {
    splat(Constant { m: table.0[k][0], m_qinv: table.0[k][1] })
}

#[inline(always)]
unsafe fn lanes(t: &LaneTwiddles<16>) -> Twiddle {
    let p = t.0.as_ptr().cast::<__m512i>();
    Twiddle {
        m: _mm512_load_si512(p),
        m_qinv: _mm512_load_si512(p.add(1)),
        m_odd: _mm512_load_si512(p.add(2)),
        m_qinv_odd: _mm512_load_si512(p.add(3)),
    }
}

/// `a z` modulo `Q`, strictly between `-Q` and `Q`, for `|a z| < 2^31 Q`.
#[inline(always)]
unsafe fn mul(a: __m512i, t: &Twiddle) -> __m512i {
    let q = _mm512_set1_epi32(Q);
    let a_odd = _mm512_srli_epi64::<32>(a);
    let low = _mm512_mul_epi32(a, t.m_qinv);
    let low_odd = _mm512_mul_epi32(a_odd, t.m_qinv_odd);
    // The low halves of the two products agree, so the high halves subtract without a borrow.
    let high = _mm512_sub_epi32(_mm512_mul_epi32(a, t.m), _mm512_mul_epi32(low, q));
    let high_odd = _mm512_sub_epi32(_mm512_mul_epi32(a_odd, t.m_odd), _mm512_mul_epi32(low_odd, q));
    // The even lanes take the high halves of `high`, moved down; the odd lanes are in place.
    _mm512_mask_shuffle_epi32::<_MM_PERM_DDBB>(high_odd, 0x5555, high)
}

/// The butterfly of the forward transform (Cooley-Tukey) on registers `i` and `j` of `r`.
#[inline(always)]
unsafe fn ct(r: &mut [__m512i; 16], i: usize, j: usize, t: &Twiddle) {
    let product = mul(r[j], t);
    r[j] = _mm512_sub_epi32(r[i], product);
    r[i] = _mm512_add_epi32(r[i], product);
}

/// The butterfly of the inverse transform (Gentleman-Sande).
#[inline(always)]
unsafe fn gs(r: &mut [__m512i; 16], i: usize, j: usize, t: &Twiddle) {
    let difference = _mm512_sub_epi32(r[i], r[j]);
    r[i] = _mm512_add_epi32(r[i], r[j]);
    r[j] = mul(difference, t);
}

/// Rearranges registers `i` and `i + 1` by `step`.
#[inline(always)]
unsafe fn permute(r: &mut [__m512i; 16], i: usize, step: &Permutation) {
    let (a, b) = (r[i], r[i + 1]);
    let indices = step.0.as_ptr().cast::<__m512i>();
    r[i] = _mm512_permutex2var_epi32(a, _mm512_load_si512(indices), b);
    r[i + 1] = _mm512_permutex2var_epi32(a, _mm512_load_si512(indices.add(1)), b);
}

#[inline(always)]
unsafe fn load(a: &Poly) -> [__m512i; 16] {
    let p = a.0.as_ptr().cast::<__m512i>();
    let mut r = [_mm512_setzero_si512(); 16];
    each!(i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] => r[i] = _mm512_load_si512(p.add(i)));
    r
}

#[inline(always)]
unsafe fn store(a: &mut Poly, r: &[__m512i; 16]) {
    let p = a.0.as_mut_ptr().cast::<__m512i>();
    each!(i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] => _mm512_store_si512(p.add(i), r[i]));
}

/// Safety: the CPU must have AVX-512F.
#[target_feature(enable = "avx512f")]
pub unsafe fn forward(a: &mut Poly) {
    let mut r = load(a);
    let z = &FORWARD_BROADCAST;
    // Distances 128 down to 16: registers 8 down to 1 apart.
    let t = broadcast(z, 1);
    each!(i in [0, 1, 2, 3, 4, 5, 6, 7] => ct(&mut r, i, i + 8, &t));
    each!(i in [0, 1, 2, 3, 8, 9, 10, 11] => ct(&mut r, i, i + 4, &broadcast(z, 2 + i / 8)));
    each!(i in [0, 1, 4, 5, 8, 9, 12, 13] => ct(&mut r, i, i + 2, &broadcast(z, 4 + i / 4)));
    each!(i in [0, 2, 4, 6, 8, 10, 12, 14] => ct(&mut r, i, i + 1, &broadcast(z, 8 + i / 2)));
    // Distances 8 down to 1, inside the registers.
    each!(i in [0, 2, 4, 6, 8, 10, 12, 14] => {
        let twiddles = &FORWARD_LANES[i / 2];
        each!(layer in [0, 1, 2, 3] => {
            permute(&mut r, i, &FORWARD_STEPS[layer]);
            ct(&mut r, i, i + 1, &lanes(&twiddles[layer]));
        });
        permute(&mut r, i, &FORWARD_STEPS[4]);
    });
    store(a, &r);
}

/// Safety: the CPU must have AVX-512F.
#[target_feature(enable = "avx512f")]
pub unsafe fn inverse(a: &mut Poly) {
    let mut r = load(a);
    let z = &INVERSE_BROADCAST;
    // Distances 1 up to 8, inside the registers.
    each!(i in [0, 2, 4, 6, 8, 10, 12, 14] => {
        let twiddles = &INVERSE_LANES[i / 2];
        // The twiddles are stored in the order of the forward transform.
        each!(step in [0, 1, 2, 3] => {
            permute(&mut r, i, &INVERSE_STEPS[step]);
            gs(&mut r, i, i + 1, &lanes(&twiddles[3 - step]));
        });
        permute(&mut r, i, &INVERSE_STEPS[4]);
    });
    // Distances 16 up to 64.
    each!(i in [0, 2, 4, 6, 8, 10, 12, 14] => gs(&mut r, i, i + 1, &broadcast(z, 8 + i / 2)));
    each!(i in [0, 1, 4, 5, 8, 9, 12, 13] => gs(&mut r, i, i + 2, &broadcast(z, 4 + i / 4)));
    each!(i in [0, 1, 2, 3, 8, 9, 10, 11] => gs(&mut r, i, i + 4, &broadcast(z, 2 + i / 8)));
    // Distance 128, with the scaling.
    let (scale, last) = (splat(SCALE), splat(LAST));
    each!(i in [0, 1, 2, 3, 4, 5, 6, 7] => {
        let (x, y) = (r[i], r[i + 8]);
        r[i] = mul(_mm512_add_epi32(x, y), &scale);
        r[i + 8] = mul(_mm512_sub_epi32(x, y), &last);
    });
    store(a, &r);
}

/// Adds the products of the even and of the odd lanes of the registers at `x` and `y`.
#[inline(always)]
unsafe fn accumulate(sums: &mut [__m512i; 2], x: *const i32, y: *const i32) {
    let (x, y) = (_mm512_load_si512(x.cast()), _mm512_load_si512(y.cast()));
    sums[0] = _mm512_add_epi64(sums[0], _mm512_mul_epi32(x, y));
    let (x, y) = (_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(y));
    sums[1] = _mm512_add_epi64(sums[1], _mm512_mul_epi32(x, y));
}

/// `2^-32` times each of the 64-bit sums, put back together in sixteen lanes.
#[inline(always)]
unsafe fn reduce(sums: [__m512i; 2]) -> __m512i {
    let (q, qinv) = (_mm512_set1_epi32(Q), _mm512_set1_epi32(QINV));
    let [even, odd] = sums;
    let even = _mm512_sub_epi64(even, _mm512_mul_epi32(_mm512_mul_epi32(even, qinv), q));
    let odd = _mm512_sub_epi64(odd, _mm512_mul_epi32(_mm512_mul_epi32(odd, qinv), q));
    _mm512_mask_shuffle_epi32::<_MM_PERM_DDBB>(odd, 0x5555, even)
}

/// `out = 2^-32 (sum(a[i] b[i]) + a2 b2)`, the last term only if there is one.
///
/// Safety: the CPU must have AVX-512F, and `a` and `b` must have the same length.
#[target_feature(enable = "avx512f")]
pub unsafe fn dot(out: &mut Poly, a: &[Poly], b: &[Poly], extra: Option<(&Poly, &Poly)>) {
    for j in (0..out.0.len()).step_by(16) {
        let mut sums = [_mm512_setzero_si512(); 2];
        for (x, y) in a.iter().zip(b) {
            accumulate(&mut sums, x.0.as_ptr().add(j), y.0.as_ptr().add(j));
        }
        if let Some((x, y)) = extra {
            accumulate(&mut sums, x.0.as_ptr().add(j), y.0.as_ptr().add(j));
        }
        _mm512_store_si512(out.0.as_mut_ptr().add(j).cast(), reduce(sums));
    }
}
