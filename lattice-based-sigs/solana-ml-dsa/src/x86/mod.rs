//! x86-64 backend: the transforms and the dot products with AVX-512 or AVX2 intrinsics, chosen at
//! run time, and the twiddle tables they read. Without either, the portable code runs.
//!
//! Both vector paths multiply by a constant `z` with Montgomery's method in the form of Seiler
//! (2018): with `z` stored as `m = z 2^32 mod Q` and `m' = m Q^-1 mod 2^32`, the product is
//! `(a m - (a m' mod 2^32) Q) / 2^32`, three signed 32x32 -> 64-bit multiplications. x86 has no
//! high half of a 32-bit product, so each multiplication is done on the even lanes and on the odd
//! lanes separately (`vpmuldq`), and the results are put back together.
//!
//! The coefficient bounds are those of the portable code: the forward transform takes
//! coefficients below `Q` and returns them below `9 Q`, the inverse takes and returns them below
//! `Q`, and the dot products accumulate in 64 bits and reduce once.

#[cfg(test)]
use crate::field::Q;
use crate::{
    field::{centered, QINV},
    ntt::{portable, INVERSE_SCALE, INVERSE_ZETAS, ZETAS},
    poly::{Poly, N},
    sample::{reject_bounded_scalar, reject_uniform_scalar},
};

/// Runs `body` once for each of the listed values of `i`, unrolled: the vector code keeps arrays
/// of registers, which stay in registers only if every index into them is a constant.
macro_rules! each {
    ($i:ident in [$($value:literal),* $(,)?] => $body:expr) => {
        $({
            let $i: usize = $value;
            $body;
        })*
    };
}

mod avx2;
mod avx512;

pub use avx2::{pack_z as pack_z_avx2, unpack_z as unpack_z_avx2};

cpufeatures::new!(has_avx2, "avx2");
cpufeatures::new!(has_avx512, "avx512f");

/// The vector paths, widest first, and whether the CPU has each.
pub(crate) fn avx512_available() -> bool {
    has_avx512::get()
}

pub(crate) fn avx2_available() -> bool {
    has_avx2::get()
}

pub fn forward(a: &mut Poly) {
    if avx512_available() {
        // SAFETY: the CPU has AVX-512F.
        unsafe { avx512::forward(a) }
    } else if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::forward(a) }
    } else {
        portable::forward(a)
    }
}

pub fn inverse_to_montgomery(a: &mut Poly) {
    if avx512_available() {
        // SAFETY: the CPU has AVX-512F.
        unsafe { avx512::inverse(a) }
    } else if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::inverse(a) }
    } else {
        portable::inverse_to_montgomery(a)
    }
}

pub fn dot(out: &mut Poly, a: &[Poly], b: &[Poly]) {
    assert!(a.len() == b.len());
    if avx512_available() {
        // SAFETY: the CPU has AVX-512F.
        unsafe { avx512::dot(out, a, b, None) }
    } else if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::dot(out, a, b, None) }
    } else {
        portable::dot(out, a, b)
    }
}

pub fn dot_plus(out: &mut Poly, a: &[Poly], b: &[Poly], a2: &Poly, b2: &Poly) {
    assert!(a.len() == b.len());
    if avx512_available() {
        // SAFETY: the CPU has AVX-512F.
        unsafe { avx512::dot(out, a, b, Some((a2, b2))) }
    } else if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::dot(out, a, b, Some((a2, b2))) }
    } else {
        portable::dot_plus(out, a, b, a2, b2)
    }
}

/// [`reject_uniform_scalar`], eight candidates at a time while they are all accepted, which is
/// the case 99% of the time. Handles public data only.
pub fn reject_uniform(a: &mut [i32; N], count: usize, bytes: &[u8]) -> usize {
    if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::reject_uniform(a, count, bytes) }
    } else {
        reject_uniform_scalar(a, count, bytes)
    }
}

/// [`reject_bounded_scalar`], sixteen half-bytes at a time. See [`avx2::reject_bounded`].
pub fn reject_bounded(a: &mut [i32; N], count: usize, bytes: &[u8], eta: i32) -> usize {
    if avx2_available() {
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::reject_bounded(a, count, bytes, eta) }
    } else {
        reject_bounded_scalar(a, count, bytes, eta)
    }
}

/// `z 2^32 mod Q`: the multiplier that makes a Montgomery multiplication multiply by `z`.
const fn montgomery(z: i32) -> i32 {
    centered((z as i64) << 32)
}

/// A constant `z` in the form the multiplication takes: `m = montgomery(z)` and `m Q^-1`.
#[derive(Clone, Copy)]
struct Constant {
    m: i32,
    m_qinv: i32,
}

impl Constant {
    const fn new(z: i32) -> Self {
        let m = montgomery(z);
        Self { m, m_qinv: m.wrapping_mul(QINV) }
    }
}

/// The scaling of the inverse transform, applied to the sums of its last layer.
const SCALE: Constant = Constant::new(INVERSE_SCALE);
/// The twiddle of the last inverse layer with the scaling folded in, applied to the differences.
const LAST: Constant = Constant::new(centered(INVERSE_ZETAS[1] as i64 * INVERSE_SCALE as i64));

/// The twiddles of the layers that run across registers, where every lane of a register uses the
/// same one, as `[m, m Q^-1]` pairs indexed like `ZETAS`. They are broadcast when loaded.
#[repr(C, align(64))]
struct Broadcast([[i32; 2]; N]);

const fn broadcast(z: &[i32; N]) -> Broadcast {
    let mut out = [[0; 2]; N];
    let mut k = 0;
    while k < N {
        let c = Constant::new(z[k]);
        out[k] = [c.m, c.m_qinv];
        k += 1;
    }
    Broadcast(out)
}

static FORWARD_BROADCAST: Broadcast = broadcast(&ZETAS);
static INVERSE_BROADCAST: Broadcast = broadcast(&INVERSE_ZETAS);

/// The layers that run inside registers work on two registers of `W` lanes at once, which hold
/// a group of `2 W` consecutive coefficients. For the butterflies of distance `len`, the first
/// register holds the coefficients of the group whose bit `len` is clear, in increasing order,
/// and the second the coefficients `len` further on: [`layout`] lists them. Between layers the
/// coefficients are rearranged from one layout to the next.
///
/// `layout::<W>(2 W)` is the natural order, in which the group is loaded and stored.
const fn layout<const W: usize>(len: usize) -> [[usize; W]; 2] {
    let mut out = [[0; W]; 2];
    let (mut c, mut i) = (0, 0);
    while i < W {
        // A distance of `2 W` (or more) means the natural order: no bit to clear.
        if len >= 2 * W || c & len == 0 {
            out[0][i] = c;
            out[1][i] = if len >= 2 * W { c + W } else { c + len };
            i += 1;
        }
        c += 1;
    }
    out
}

/// The twiddles of one register of butterflies inside registers: for each lane, the `m` and
/// `m Q^-1` of its twiddle, first for the lanes as they are (the even lanes are read), then
/// moved down by one lane, for the odd lanes.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct LaneTwiddles<const W: usize>([[i32; W]; 4]);

/// The twiddles of the butterflies of distance `len` in group `group` (of `2 W` coefficients),
/// taken from `z` (the forward or inverse twiddles, indexed like `ZETAS`).
const fn lane_twiddles<const W: usize>(z: &[i32; N], len: usize, group: usize) -> LaneTwiddles<W> {
    // The butterfly of coefficient `c` and `c + len` uses the twiddle of its block of `2 len`.
    const fn at(len: usize, c: usize) -> usize {
        N / (2 * len) + c / (2 * len)
    }
    let first = layout::<W>(len)[0];
    let mut out = [[0; W]; 4];
    let mut i = 0;
    while i < W {
        let even = Constant::new(z[at(len, 2 * W * group + first[i])]);
        let odd = Constant::new(z[at(len, 2 * W * group + first[i | 1])]);
        out[0][i] = even.m;
        out[1][i] = even.m_qinv;
        out[2][i] = odd.m;
        out[3][i] = odd.m_qinv;
        i += 1;
    }
    LaneTwiddles(out)
}

/// The twiddles of every layer inside registers, for all `N / (2 W)` groups: `LAYERS` layers of
/// decreasing distance from `2^(LAYERS - 1)` (the forward order), group by group.
const fn lane_table<const W: usize, const LAYERS: usize, const GROUPS: usize>(
    z: &[i32; N],
) -> [[LaneTwiddles<W>; LAYERS]; GROUPS] {
    assert!(GROUPS * 2 * W == N && 1 << LAYERS == W);
    let mut out = [[LaneTwiddles([[0; W]; 4]); LAYERS]; GROUPS];
    let mut group = 0;
    while group < GROUPS {
        let mut layer = 0;
        while layer < LAYERS {
            out[group][layer] = lane_twiddles::<W>(z, W >> (layer + 1), group);
            layer += 1;
        }
        group += 1;
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;
    use {
        super::*,
        crate::ntt::tests::{canonical, max_abs, random_poly, transform_input},
        std::vec::Vec,
    };

    // The AVX2 path, for the timings, on CPUs that would otherwise run the AVX-512 one.

    pub fn avx2_forward(a: &mut Poly) {
        assert!(avx2_available());
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::forward(a) }
    }

    pub fn avx2_inverse(a: &mut Poly) {
        assert!(avx2_available());
        // SAFETY: the CPU has AVX2.
        unsafe { avx2::inverse(a) }
    }

    pub fn avx2_dot(out: &mut Poly, a: &[Poly], b: &[Poly]) {
        assert!(avx2_available() && a.len() == b.len());
        // SAFETY: the CPU has AVX2 and the inputs have the same length.
        unsafe { avx2::dot(out, a, b, None) }
    }

    /// Every path the CPU can run, by name.
    type Paths = Vec<(&'static str, unsafe fn(&mut Poly), unsafe fn(&mut Poly))>;

    fn paths() -> Paths {
        let mut paths: Paths = Vec::new();
        if avx512_available() {
            paths.push(("avx512", avx512::forward, avx512::inverse));
        }
        if avx2_available() {
            paths.push(("avx2", avx2::forward, avx2::inverse));
        }
        paths
    }

    #[test]
    fn layouts() {
        assert_eq!(layout::<8>(16), [[0, 1, 2, 3, 4, 5, 6, 7], [8, 9, 10, 11, 12, 13, 14, 15]]);
        assert_eq!(layout::<8>(4), [[0, 1, 2, 3, 8, 9, 10, 11], [4, 5, 6, 7, 12, 13, 14, 15]]);
        assert_eq!(layout::<8>(1), [[0, 2, 4, 6, 8, 10, 12, 14], [1, 3, 5, 7, 9, 11, 13, 15]]);
    }

    #[test]
    fn forward_matches_portable() {
        for (name, forward, _) in paths() {
            for seed in 0..50 {
                let input = transform_input(seed);
                let (mut want, mut got) = (input, input);
                portable::forward(&mut want);
                // SAFETY: `paths` lists only what the CPU has.
                unsafe { forward(&mut got) };
                assert_eq!(canonical(&got), canonical(&want), "{name}, seed {seed}");
                assert!(max_abs(&got) < 9 * Q, "{name}");
            }
        }
    }

    #[test]
    fn inverse_matches_portable() {
        for (name, _, inverse) in paths() {
            for seed in 0..50 {
                let input = transform_input(seed);
                let (mut want, mut got) = (input, input);
                portable::inverse_to_montgomery(&mut want);
                // SAFETY: as above.
                unsafe { inverse(&mut got) };
                assert_eq!(canonical(&got), canonical(&want), "{name}, seed {seed}");
                assert!(max_abs(&got) < Q, "{name}");
            }
        }
    }

    #[test]
    fn reject_bounded_matches_scalar() {
        for seed in 0..20u64 {
            let noise = random_poly(seed, 127);
            let bytes: Vec<u8> = (0..272).map(|i| (noise.0[i % 256] >> (i % 3)) as u8 ^ (i as u8)).collect();
            for eta in [2, 4] {
                for (start, len) in [(0, 272), (0, 136), (100, 136), (236, 136), (241, 30), (255, 9), (3, 5)] {
                    let (mut want, mut got) = ([-9; N], [-9; N]);
                    let count = reject_bounded_scalar(&mut want, start, &bytes[..len], eta);
                    assert_eq!(reject_bounded(&mut got, start, &bytes[..len], eta), count);
                    assert_eq!(got[..count], want[..count], "eta {eta}, from {start}, {len} bytes");
                }
            }
        }
    }

    #[test]
    fn reject_uniform_matches_scalar() {
        for seed in 0..20u64 {
            let noise = random_poly(seed, 127);
            let mut bytes: Vec<u8> = (0..840).map(|i| (noise.0[i % 256] as u8).wrapping_mul(i as u8 | 1)).collect();
            // Plant rejected candidates (0x7fffff after masking), densely in later rounds.
            for i in (0..840 / 3).filter(|i| i % (37 - seed as usize) == 5) {
                bytes[3 * i..3 * i + 3].fill(0xff);
            }
            for (start, len) in [(0, 840), (0, 168), (250, 840), (255, 27), (3, 30)] {
                let (mut want, mut got) = ([-1; N], [-1; N]);
                let count = reject_uniform_scalar(&mut want, start, &bytes[..len]);
                assert_eq!(reject_uniform(&mut got, start, &bytes[..len]), count);
                assert_eq!(got[..count], want[..count]);
            }
        }
    }

    #[test]
    fn unpack_z_matches_definition() {
        if !avx2_available() {
            return;
        }
        let bytes: Vec<u8> = (0..640u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for bits in [18, 20] {
            let input = &bytes[..32 * bits as usize];
            // Coefficient `i` is `2^(bits - 1)` minus bits `bits i ..` of the input, little-endian.
            let bit = |k: usize| (input[k / 8] >> (k % 8)) as i32 & 1;
            let want: Vec<i32> = (0..N)
                .map(|i| (1 << (bits - 1)) - (0..bits as usize).map(|b| bit(bits as usize * i + b) << b).sum::<i32>())
                .collect();
            let mut got = Poly::ZERO;
            // SAFETY: the CPU has AVX2.
            unsafe { avx2::unpack_z(&mut got, input, bits) };
            assert_eq!(got.0[..], want[..], "{bits} bits");
        }
    }

    #[test]
    fn pack_z_matches_definition() {
        if !avx2_available() {
            return;
        }
        for bits in [18u32, 20] {
            let gamma1 = 1i32 << (bits - 1);
            // Coefficients in (-gamma1, gamma1], both ends included.
            let mut a = random_poly(bits as u64, gamma1 - 1);
            (a.0[0], a.0[255]) = (gamma1, -gamma1 + 1);
            let mut got = std::vec![0u8; 32 * bits as usize];
            // SAFETY: the CPU has AVX2.
            unsafe { avx2::pack_z(&mut got, &a, bits) };
            let mut want = std::vec![0u8; 32 * bits as usize];
            for (i, &x) in a.0.iter().enumerate() {
                for b in 0..bits as usize {
                    let k = bits as usize * i + b;
                    want[k / 8] |= ((((gamma1 - x) >> b) & 1) as u8) << (k % 8);
                }
            }
            assert_eq!(got, want, "{bits} bits");
            let mut back = Poly::ZERO;
            // SAFETY: the CPU has AVX2.
            unsafe { avx2::unpack_z(&mut back, &got, bits) };
            assert_eq!(back.0, a.0, "{bits} bits");
        }
    }

    #[test]
    fn dot_matches_portable() {
        type Dot = unsafe fn(&mut Poly, &[Poly], &[Poly], Option<(&Poly, &Poly)>);
        let mut dots: Vec<(&str, Dot)> = Vec::new();
        if avx512_available() {
            dots.push(("avx512", avx512::dot));
        }
        if avx2_available() {
            dots.push(("avx2", avx2::dot));
        }
        for (name, dot) in dots {
            for count in 1..=8 {
                let a: Vec<Poly> = (0..count).map(|i| random_poly(100 + i, Q - 1)).collect();
                let b: Vec<Poly> = (0..count).map(|i| random_poly(200 + i, 9 * Q - 1)).collect();
                let (mut want, mut got) = (Poly::ZERO, Poly::ZERO);
                portable::dot(&mut want, &a, &b);
                // SAFETY: as above.
                unsafe { dot(&mut got, &a, &b, None) };
                assert_eq!(got.0, want.0, "{name}, {count} terms");
                if count < 8 {
                    let (a2, b2) = (random_poly(300 + count, 9 * Q - 1), random_poly(400 + count, 9 * Q - 1));
                    portable::dot_plus(&mut want, &a, &b, &a2, &b2);
                    // SAFETY: as above.
                    unsafe { dot(&mut got, &a, &b, Some((&a2, &b2))) };
                    assert_eq!(got.0, want.0, "{name}, {count} terms and one");
                }
            }
        }
    }
}
