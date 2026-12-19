//! The AVX2 path: eight coefficients per register.
//!
//! Sixteen registers cannot hold a polynomial, so each transform makes two passes over it: three
//! layers on columns of eight registers whose coefficients are 32 apart, then five layers on
//! blocks of 32 consecutive coefficients. The last three of those pair coefficients inside a
//! register; there, two registers are rearranged (see [`super::layout`]) so that the pairs line up
//! across them, and put back in order afterwards.

use {
    super::{lane_table, Broadcast, Constant, LaneTwiddles, FORWARD_BROADCAST, INVERSE_BROADCAST, LAST, SCALE},
    crate::{
        field::{Q, QINV},
        ntt::{INVERSE_ZETAS, ZETAS},
        poly::{Poly, N},
        sample::{reject_bounded_scalar, reject_uniform_scalar, COMPACT},
    },
    core::arch::x86_64::*,
};

static FORWARD_LANES: [[LaneTwiddles<8>; 3]; 16] = lane_table(&ZETAS);
static INVERSE_LANES: [[LaneTwiddles<8>; 3]; 16] = lane_table(&INVERSE_ZETAS);

/// A constant to multiply by, per lane: `m` and `m Q^-1`, read from the even lanes, then the same
/// for the odd lanes, moved down one lane.
struct Twiddle {
    m: __m256i,
    m_qinv: __m256i,
    m_odd: __m256i,
    m_qinv_odd: __m256i,
}

#[inline(always)]
unsafe fn splat(c: Constant) -> Twiddle {
    let (m, m_qinv) = (_mm256_set1_epi32(c.m), _mm256_set1_epi32(c.m_qinv));
    Twiddle { m, m_qinv, m_odd: m, m_qinv_odd: m_qinv }
}

/// The twiddle `k` of `table`, the same in every lane.
#[inline(always)]
unsafe fn broadcast(table: &Broadcast, k: usize) -> Twiddle {
    splat(Constant { m: table.0[k][0], m_qinv: table.0[k][1] })
}

#[inline(always)]
unsafe fn lanes(t: &LaneTwiddles<8>) -> Twiddle {
    let p = t.0.as_ptr().cast::<__m256i>();
    Twiddle {
        m: _mm256_load_si256(p),
        m_qinv: _mm256_load_si256(p.add(1)),
        m_odd: _mm256_load_si256(p.add(2)),
        m_qinv_odd: _mm256_load_si256(p.add(3)),
    }
}

/// `a z` modulo `Q`, strictly between `-Q` and `Q`, for `|a z| < 2^31 Q`.
#[inline(always)]
unsafe fn mul(a: __m256i, t: &Twiddle) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let a_odd = _mm256_srli_epi64::<32>(a);
    let low = _mm256_mul_epi32(a, t.m_qinv);
    let low_odd = _mm256_mul_epi32(a_odd, t.m_qinv_odd);
    // The low halves of the two products agree, so the high halves subtract without a borrow.
    let high = _mm256_sub_epi32(_mm256_mul_epi32(a, t.m), _mm256_mul_epi32(low, q));
    let high_odd = _mm256_sub_epi32(_mm256_mul_epi32(a_odd, t.m_odd), _mm256_mul_epi32(low_odd, q));
    _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(high), high_odd)
}

/// The butterfly of the forward transform (Cooley-Tukey) on registers `i` and `j` of `r`.
#[inline(always)]
unsafe fn ct<const LEN: usize>(r: &mut [__m256i; LEN], i: usize, j: usize, t: &Twiddle) {
    let product = mul(r[j], t);
    r[j] = _mm256_sub_epi32(r[i], product);
    r[i] = _mm256_add_epi32(r[i], product);
}

/// The butterfly of the inverse transform (Gentleman-Sande).
#[inline(always)]
unsafe fn gs<const LEN: usize>(r: &mut [__m256i; LEN], i: usize, j: usize, t: &Twiddle) {
    let difference = _mm256_sub_epi32(r[i], r[j]);
    r[i] = _mm256_add_epi32(r[i], r[j]);
    r[j] = mul(difference, t);
}

// The rearrangements between the layouts of two registers. Each is its own inverse: from the
// natural order, `swap128` gives the layout of distance 4, `swap64` then that of distance 2 and
// `swap32` that of distance 1.

#[inline(always)]
unsafe fn swap128(r: &mut [__m256i; 4], i: usize) {
    let (a, b) = (r[i], r[i + 1]);
    r[i] = _mm256_permute2x128_si256::<0x20>(a, b);
    r[i + 1] = _mm256_permute2x128_si256::<0x31>(a, b);
}

#[inline(always)]
unsafe fn swap64(r: &mut [__m256i; 4], i: usize) {
    let (a, b) = (r[i], r[i + 1]);
    r[i] = _mm256_unpacklo_epi64(a, b);
    r[i + 1] = _mm256_unpackhi_epi64(a, b);
}

#[inline(always)]
unsafe fn swap32(r: &mut [__m256i; 4], i: usize) {
    let (a, b) = (r[i], r[i + 1]);
    r[i] = _mm256_blend_epi32::<0xaa>(a, _mm256_slli_epi64::<32>(b));
    r[i + 1] = _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(a), b);
}

/// Safety: the CPU must have AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn forward(a: &mut Poly) {
    let p = a.0.as_mut_ptr().cast::<__m256i>();
    let z = &FORWARD_BROADCAST;
    // Distances 128, 64 and 32: registers 4, 2 and 1 apart in a column.
    for column in 0..4 {
        let mut r = [_mm256_setzero_si256(); 8];
        each!(k in [0, 1, 2, 3, 4, 5, 6, 7] => r[k] = _mm256_load_si256(p.add(column + 4 * k)));
        let t = broadcast(z, 1);
        each!(k in [0, 1, 2, 3] => ct(&mut r, k, k + 4, &t));
        each!(k in [0, 1, 4, 5] => ct(&mut r, k, k + 2, &broadcast(z, 2 + k / 4)));
        each!(k in [0, 2, 4, 6] => ct(&mut r, k, k + 1, &broadcast(z, 4 + k / 2)));
        each!(k in [0, 1, 2, 3, 4, 5, 6, 7] => _mm256_store_si256(p.add(column + 4 * k), r[k]));
    }
    // Distances 16 down to 1, on blocks of four registers.
    for block in 0..8 {
        let mut r = [_mm256_setzero_si256(); 4];
        each!(i in [0, 1, 2, 3] => r[i] = _mm256_load_si256(p.add(4 * block + i)));
        let t = broadcast(z, 8 + block);
        ct(&mut r, 0, 2, &t);
        ct(&mut r, 1, 3, &t);
        ct(&mut r, 0, 1, &broadcast(z, 16 + 2 * block));
        ct(&mut r, 2, 3, &broadcast(z, 17 + 2 * block));
        let twiddles = &FORWARD_LANES[2 * block..][..2];
        each!(i in [0, 2] => {
            swap128(&mut r, i);
            ct(&mut r, i, i + 1, &lanes(&twiddles[i / 2][0]));
            swap64(&mut r, i);
            ct(&mut r, i, i + 1, &lanes(&twiddles[i / 2][1]));
            swap32(&mut r, i);
            ct(&mut r, i, i + 1, &lanes(&twiddles[i / 2][2]));
            swap32(&mut r, i);
            swap64(&mut r, i);
            swap128(&mut r, i);
        });
        each!(i in [0, 1, 2, 3] => _mm256_store_si256(p.add(4 * block + i), r[i]));
    }
}

/// Safety: the CPU must have AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn inverse(a: &mut Poly) {
    let p = a.0.as_mut_ptr().cast::<__m256i>();
    let z = &INVERSE_BROADCAST;
    // Distances 1 up to 16, on blocks of four registers.
    for block in 0..8 {
        let mut r = [_mm256_setzero_si256(); 4];
        each!(i in [0, 1, 2, 3] => r[i] = _mm256_load_si256(p.add(4 * block + i)));
        let twiddles = &INVERSE_LANES[2 * block..][..2];
        each!(i in [0, 2] => {
            swap128(&mut r, i);
            swap64(&mut r, i);
            swap32(&mut r, i);
            gs(&mut r, i, i + 1, &lanes(&twiddles[i / 2][2]));
            swap32(&mut r, i);
            gs(&mut r, i, i + 1, &lanes(&twiddles[i / 2][1]));
            swap64(&mut r, i);
            gs(&mut r, i, i + 1, &lanes(&twiddles[i / 2][0]));
            swap128(&mut r, i);
        });
        gs(&mut r, 0, 1, &broadcast(z, 16 + 2 * block));
        gs(&mut r, 2, 3, &broadcast(z, 17 + 2 * block));
        let t = broadcast(z, 8 + block);
        gs(&mut r, 0, 2, &t);
        gs(&mut r, 1, 3, &t);
        each!(i in [0, 1, 2, 3] => _mm256_store_si256(p.add(4 * block + i), r[i]));
    }
    // Distances 32, 64 and 128, the last one with the scaling.
    let (scale, last) = (splat(SCALE), splat(LAST));
    for column in 0..4 {
        let mut r = [_mm256_setzero_si256(); 8];
        each!(k in [0, 1, 2, 3, 4, 5, 6, 7] => r[k] = _mm256_load_si256(p.add(column + 4 * k)));
        each!(k in [0, 2, 4, 6] => gs(&mut r, k, k + 1, &broadcast(z, 4 + k / 2)));
        each!(k in [0, 1, 4, 5] => gs(&mut r, k, k + 2, &broadcast(z, 2 + k / 4)));
        each!(k in [0, 1, 2, 3] => {
            let (x, y) = (r[k], r[k + 4]);
            r[k] = mul(_mm256_add_epi32(x, y), &scale);
            r[k + 4] = mul(_mm256_sub_epi32(x, y), &last);
        });
        each!(k in [0, 1, 2, 3, 4, 5, 6, 7] => _mm256_store_si256(p.add(column + 4 * k), r[k]));
    }
}

/// Adds the products of the even and of the odd lanes of the registers at `x` and `y`.
#[inline(always)]
unsafe fn accumulate(sums: &mut [__m256i; 2], x: *const i32, y: *const i32) {
    let (x, y) = (_mm256_load_si256(x.cast()), _mm256_load_si256(y.cast()));
    sums[0] = _mm256_add_epi64(sums[0], _mm256_mul_epi32(x, y));
    let (x, y) = (_mm256_srli_epi64::<32>(x), _mm256_srli_epi64::<32>(y));
    sums[1] = _mm256_add_epi64(sums[1], _mm256_mul_epi32(x, y));
}

/// `2^-32` times each of the 64-bit sums, put back together in eight lanes.
#[inline(always)]
unsafe fn reduce(sums: [__m256i; 2]) -> __m256i {
    let (q, qinv) = (_mm256_set1_epi32(Q), _mm256_set1_epi32(QINV));
    let [even, odd] = sums;
    let even = _mm256_sub_epi64(even, _mm256_mul_epi32(_mm256_mul_epi32(even, qinv), q));
    let odd = _mm256_sub_epi64(odd, _mm256_mul_epi32(_mm256_mul_epi32(odd, qinv), q));
    _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(even), odd)
}

/// `out = 2^-32 (sum(a[i] b[i]) + a2 b2)`, the last term only if there is one.
///
/// Safety: the CPU must have AVX2, and `a` and `b` must have the same length.
#[target_feature(enable = "avx2")]
pub unsafe fn dot(out: &mut Poly, a: &[Poly], b: &[Poly], extra: Option<(&Poly, &Poly)>) {
    for j in (0..out.0.len()).step_by(8) {
        let mut sums = [_mm256_setzero_si256(); 2];
        for (x, y) in a.iter().zip(b) {
            accumulate(&mut sums, x.0.as_ptr().add(j), y.0.as_ptr().add(j));
        }
        if let Some((x, y)) = extra {
            accumulate(&mut sums, x.0.as_ptr().add(j), y.0.as_ptr().add(j));
        }
        _mm256_store_si256(out.0.as_mut_ptr().add(j).cast(), reduce(sums));
    }
}

/// See [`super::reject_uniform`].
///
/// Safety: the CPU must have AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn reject_uniform(a: &mut [i32; N], mut count: usize, bytes: &[u8]) -> usize {
    /// Spreads four 3-byte candidates over four lanes, zeroing the top byte of each: the first
    /// four of a step start at byte 0 of the low half, the last four at byte 4 of the high half,
    /// which is loaded from the 16 bytes that end the step.
    const SPREAD: [i8; 32] = [
        0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, //
        4, 5, 6, -1, 7, 8, 9, -1, 10, 11, 12, -1, 13, 14, 15, -1,
    ];
    let spread = _mm256_loadu_si256(SPREAD.as_ptr().cast());
    let (mask, q) = (_mm256_set1_epi32(0x7f_ffff), _mm256_set1_epi32(Q));
    let mut pos = 0;
    while count + 8 <= N && pos + 24 <= bytes.len() {
        let low = _mm_loadu_si128(bytes.as_ptr().add(pos).cast());
        let high = _mm_loadu_si128(bytes.as_ptr().add(pos + 8).cast());
        let candidates = _mm256_and_si256(_mm256_shuffle_epi8(_mm256_set_m128i(high, low), spread), mask);
        _mm256_storeu_si256(a.as_mut_ptr().add(count).cast(), candidates);
        // Candidates are below 2^23, so the signed comparison is exact.
        let accepted = _mm256_movemask_ps(_mm256_castsi256_ps(_mm256_cmpgt_epi32(q, candidates)));
        if accepted == 0xff {
            count += 8;
        } else {
            count = reject_uniform_scalar(a, count, &bytes[pos..pos + 24]);
        }
        pos += 24;
    }
    reject_uniform_scalar(a, count, &bytes[pos..])
}

/// `unpack_z` for `bits` (18 or 20) bits per coefficient: each coefficient becomes `2^(bits - 1)`
/// minus its bits.
///
/// Each half of a register takes four coefficients, `bits / 2` bytes: a byte shuffle gives each
/// lane the three bytes its coefficient starts in, and a shift and a mask take it out.
///
/// Safety: the CPU must have AVX2. Panics unless `input` holds `32 bits` bytes.
#[target_feature(enable = "avx2")]
pub unsafe fn unpack_z(a: &mut Poly, input: &[u8], bits: u32) {
    let (bytes, shuffle, shifts): (usize, [i8; 16], [i32; 4]) = if bits == 18 {
        (9, [0, 1, 2, -1, 2, 3, 4, -1, 4, 5, 6, -1, 6, 7, 8, -1], [0, 2, 4, 6])
    } else {
        (10, [0, 1, 2, -1, 2, 3, 4, -1, 5, 6, 7, -1, 7, 8, 9, -1], [0, 4, 0, 4])
    };
    assert!(input.len() == 64 * bytes);
    let shuffle = _mm256_broadcastsi128_si256(_mm_loadu_si128(shuffle.as_ptr().cast()));
    let [s0, s1, s2, s3] = shifts;
    let shifts = _mm256_setr_epi32(s0, s1, s2, s3, s0, s1, s2, s3);
    let (mask, gamma1) = (_mm256_set1_epi32((1 << bits) - 1), _mm256_set1_epi32(1 << (bits - 1)));
    /// The eight coefficients packed at `p`, from the 16 bytes at `p` and at `p + bytes`.
    #[inline(always)]
    unsafe fn eight(p: *const u8, bytes: usize, shuffle: __m256i, shifts: __m256i, mask: __m256i) -> __m256i {
        let packed = _mm256_loadu2_m128i(p.add(bytes).cast(), p.cast());
        _mm256_and_si256(_mm256_srlv_epi32(_mm256_shuffle_epi8(packed, shuffle), shifts), mask)
    }
    let out = a.0.as_mut_ptr().cast::<__m256i>();
    // Each 16-byte load reads past its coefficients, so the last eight go through a padded copy.
    for i in 0..31 {
        let x = eight(input.as_ptr().add(2 * bytes * i), bytes, shuffle, shifts, mask);
        _mm256_store_si256(out.add(i), _mm256_sub_epi32(gamma1, x));
    }
    let mut last = [0u8; 32];
    last[..2 * bytes].copy_from_slice(&input[62 * bytes..]);
    let x = eight(last.as_ptr(), bytes, shuffle, shifts, mask);
    _mm256_store_si256(out.add(31), _mm256_sub_epi32(gamma1, x));
    // The input is the mask when signing.
    crate::ct::wipe(&mut last);
}

/// [`reject_bounded_scalar`], sixteen half-bytes at a time, as the NEON code does it.
///
/// A byte shuffle maps every half-byte to its coefficient, without a branch or a memory index
/// that depends on it. The accepted coefficients are then moved together by a shuffle chosen by
/// which half-bytes were accepted: that set is the one thing the rejection loop may reveal about
/// its input, and the scalar loop reveals it too, through the addresses it writes to.
///
/// Safety: the CPU must have AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn reject_bounded(a: &mut [i32; N], mut count: usize, bytes: &[u8], eta: i32) -> usize {
    // The coefficient of each half-byte, and the bound below which half-bytes are accepted: for
    // `eta` 2, `2 - t mod 5` for `t < 15`; for `eta` 4, `4 - t` for `t < 9`.
    let (values, bound): ([i8; 16], i8) = if eta == 2 {
        ([2, 1, 0, -1, -2, 2, 1, 0, -1, -2, 2, 1, 0, -1, -2, 0], 15)
    } else {
        ([4, 3, 2, 1, 0, -1, -2, -3, -4, 0, 0, 0, 0, 0, 0, 0], 9)
    };
    let values = _mm_loadu_si128(values.as_ptr().cast());
    let (bound, low_bits) = (_mm_set1_epi8(bound), _mm_set1_epi8(15));
    let mut pos = 0;
    // A step stores eight lanes twice, the second time at most eight coefficients further on.
    while count + 16 <= N && pos + 8 <= bytes.len() {
        let byte = _mm_loadl_epi64(bytes.as_ptr().add(pos).cast());
        let (low, high) = (_mm_and_si128(byte, low_bits), _mm_and_si128(_mm_srli_epi16::<4>(byte), low_bits));
        // The half-bytes in the order of the stream.
        let t = _mm_unpacklo_epi8(low, high);
        let value = _mm_shuffle_epi8(values, t);
        let accepted = _mm_movemask_epi8(_mm_cmpgt_epi8(bound, t)) as u32;
        let masks = [accepted as u8, (accepted >> 8) as u8];
        crate::ct::declassify(&masks);
        // The upper eight coefficients, moved down, for the second half.
        let halves = [value, _mm_srli_si128::<8>(value)];
        for (half, mask) in halves.into_iter().zip(masks) {
            let compact = _mm_shuffle_epi8(half, _mm_loadl_epi64(COMPACT[mask as usize].as_ptr().cast()));
            _mm256_storeu_si256(a.as_mut_ptr().add(count).cast(), _mm256_cvtepi8_epi32(compact));
            count += mask.count_ones() as usize;
        }
        pos += 8;
    }
    reject_bounded_scalar(a, count, &bytes[pos..], eta)
}

/// `pack_z` for `bits` (18 or 20) bits per coefficient, the inverse of [`unpack_z`]: writes
/// `2^(bits - 1)` minus each coefficient in `bits` bits.
///
/// Each half of a register packs four coefficients into `bits / 2` bytes: every lane is shifted
/// to its coefficient's bit position, then one byte shuffle places the first and third
/// coefficients and another the second and fourth, which share a byte with each of their
/// neighbours, so the two are or-ed.
///
/// Safety: the CPU must have AVX2. Panics unless `out` holds `32 bits` bytes.
#[target_feature(enable = "avx2")]
pub unsafe fn pack_z(out: &mut [u8], a: &Poly, bits: u32) {
    let (bytes, shifts, even, odd): (usize, [i32; 4], [i8; 16], [i8; 16]) = if bits == 18 {
        (
            9,
            [0, 2, 4, 6],
            [0, 1, 2, -1, 8, 9, 10, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            [-1, -1, 4, 5, 6, -1, 12, 13, 14, -1, -1, -1, -1, -1, -1, -1],
        )
    } else {
        (
            10,
            [0, 4, 0, 4],
            [0, 1, 2, -1, -1, 8, 9, 10, -1, -1, -1, -1, -1, -1, -1, -1],
            [-1, -1, 4, 5, 6, -1, -1, 12, 13, 14, -1, -1, -1, -1, -1, -1],
        )
    };
    assert!(out.len() == 64 * bytes);
    let [s0, s1, s2, s3] = shifts;
    let shifts = _mm256_setr_epi32(s0, s1, s2, s3, s0, s1, s2, s3);
    let even = _mm256_broadcastsi128_si256(_mm_loadu_si128(even.as_ptr().cast()));
    let odd = _mm256_broadcastsi128_si256(_mm_loadu_si128(odd.as_ptr().cast()));
    let gamma1 = _mm256_set1_epi32(1 << (bits - 1));
    let input = a.0.as_ptr().cast::<__m256i>();
    /// The eight coefficients at `p`, packed into the low bytes of each half.
    #[inline(always)]
    unsafe fn eight(p: *const __m256i, gamma1: __m256i, shifts: __m256i, even: __m256i, odd: __m256i) -> __m256i {
        let x = _mm256_sllv_epi32(_mm256_sub_epi32(gamma1, _mm256_load_si256(p)), shifts);
        _mm256_or_si256(_mm256_shuffle_epi8(x, even), _mm256_shuffle_epi8(x, odd))
    }
    // Each half is stored as 16 bytes, of which the next store overwrites the excess; the last
    // register goes through a buffer, so that nothing is written past `out`.
    for i in 0..31 {
        let p = out.as_mut_ptr().add(2 * bytes * i);
        _mm256_storeu2_m128i(p.add(bytes).cast(), p.cast(), eight(input.add(i), gamma1, shifts, even, odd));
    }
    let mut last = [0u8; 32];
    let packed = eight(input.add(31), gamma1, shifts, even, odd);
    _mm256_storeu2_m128i(last.as_mut_ptr().add(bytes).cast(), last.as_mut_ptr().cast(), packed);
    out[62 * bytes..].copy_from_slice(&last[..2 * bytes]);
}
