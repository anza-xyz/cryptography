//! SHAKE256 instantiation of the tweakable hashes (FIPS 205 section 11.1).

use super::{fill, Hasher, CHUNK};
use crate::adrs::Adrs;
use crate::keccak::{self, Sponge, RATE_SHAKE256};

pub struct Shake<const N: usize> {
    pk_seed: [u8; N],
    /// `PK.seed` as little-endian Keccak lanes (first `N / 8` used).
    seed_lanes: [u64; 4],
}

/// The 32-byte big-endian ADRS as four little-endian Keccak lanes.
#[inline(always)]
fn adrs_lanes(a: &Adrs) -> [u64; 4] {
    core::array::from_fn(|k| (a.0[2 * k].swap_bytes() as u64) | ((a.0[2 * k + 1].swap_bytes() as u64) << 32))
}

/// The padded single-block sponge input `PK.seed || ADRS || parts...`, built lane by lane (every
/// field is a whole number of lanes since `N` is a multiple of 8).
#[inline(always)]
fn absorb_block<const N: usize>(seed: &[u64; 4], adrs: &Adrs, parts: &[&[u8; N]]) -> [u64; 25] {
    let w = N / 8;
    let mut st = [0u64; 25];
    st[..w].copy_from_slice(&seed[..w]);
    st[w..w + 4].copy_from_slice(&adrs_lanes(adrs));
    let mut o = w + 4;
    for p in parts {
        for (s, c) in st[o..o + w].iter_mut().zip(p.as_chunks::<8>().0) {
            *s = u64::from_le_bytes(*c);
        }
        o += w;
    }
    // SHAKE padding: suffix 0x1f after the message, 0x80 in the last byte of the rate.
    st[o] ^= 0x1f;
    st[RATE_SHAKE256 / 8 - 1] ^= 0x80 << 56;
    st
}

#[inline(always)]
fn squeeze<const N: usize>(st: &[u64; 25]) -> [u8; N] {
    let mut out = [0u8; N];
    for (c, s) in out.as_chunks_mut::<8>().0.iter_mut().zip(st.iter()) {
        *c = s.to_le_bytes();
    }
    out
}

impl<const N: usize> Hasher<N> for Shake<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut seed_lanes = [0u64; 4];
        for (l, c) in seed_lanes.iter_mut().zip(pk_seed.as_chunks::<8>().0) {
            *l = u64::from_le_bytes(*c);
        }
        Self { pk_seed: *pk_seed, seed_lanes }
    }

    fn prf(&self, sk_seed: &[u8; N], adrs: &[Adrs], out: &mut [[u8; N]]) {
        for (a, o) in adrs.chunks(CHUNK).zip(out.chunks_mut(CHUNK)) {
            let mut st = [[0u64; 25]; CHUNK];
            for (s, a) in st.iter_mut().zip(a) {
                *s = absorb_block(&self.seed_lanes, a, &[sk_seed]);
            }
            keccak::permute_batch(&mut st[..a.len()]);
            for (o, s) in o.iter_mut().zip(st.iter()) {
                *o = squeeze(s);
            }
            crate::secret::wipe_nodes(&mut st);
        }
    }

    fn f(&self, adrs: &[Adrs], data: &mut [[u8; N]]) {
        for (a, d) in adrs.chunks(CHUNK).zip(data.chunks_mut(CHUNK)) {
            let mut st = [[0u64; 25]; CHUNK];
            for ((s, a), d) in st.iter_mut().zip(a).zip(d.iter()) {
                *s = absorb_block(&self.seed_lanes, a, &[d]);
            }
            keccak::permute_batch(&mut st[..a.len()]);
            for (d, s) in d.iter_mut().zip(st.iter()) {
                *d = squeeze(s);
            }
            // The states hold secret chain values and `FORS` leaves.
            crate::secret::wipe_nodes(&mut st);
        }
    }

    fn h(&self, adrs: &[Adrs], children: &[[u8; N]], out: &mut [[u8; N]]) {
        for ((a, c), o) in adrs.chunks(CHUNK).zip(children.chunks(2 * CHUNK)).zip(out.chunks_mut(CHUNK)) {
            let mut st = [[0u64; 25]; CHUNK];
            for ((s, a), c) in st.iter_mut().zip(a).zip(c.as_chunks::<2>().0) {
                *s = absorb_block(&self.seed_lanes, a, &[&c[0], &c[1]]);
            }
            keccak::permute_batch(&mut st[..a.len()]);
            for (o, s) in o.iter_mut().zip(st.iter()) {
                *o = squeeze(s);
            }
        }
    }

    fn t(&self, adrs: &Adrs, data: &[[u8; N]]) -> [u8; N] {
        let mut h = Sponge::shake256();
        h.update(&self.pk_seed);
        h.update(&adrs.to_bytes());
        for d in data {
            h.update(d);
        }
        let mut out = [0u8; N];
        h.finalize_into(&mut out);
        out
    }

    fn t_batch(&self, adrs: &[Adrs], data: &[[u8; N]], out: &mut [[u8; N]]) {
        let len = data.len() / adrs.len();
        // Message: PK.seed || ADRS || data, then the SHAKE padding.
        let msg_len = N + 32 + len * N;
        let nb = (msg_len + 1).div_ceil(RATE_SHAKE256);
        for ((ad, data), out) in adrs.chunks(CHUNK).zip(data.chunks(CHUNK * len)).zip(out.chunks_mut(CHUNK)) {
            let lanes = ad.len();
            let mut st = [[0u64; 25]; CHUNK];
            let mut heads = [[0u8; 64]; CHUNK];
            for (h, a) in heads.iter_mut().zip(ad) {
                h[..N].copy_from_slice(&self.pk_seed);
                h[N..N + 32].copy_from_slice(&a.to_bytes());
            }
            for j in 0..nb {
                for (i, s) in st[..lanes].iter_mut().enumerate() {
                    let mut b = [0u8; RATE_SHAKE256];
                    fill(&mut b, j * RATE_SHAKE256, &heads[i][..N + 32], data[i * len..(i + 1) * len].as_flattened());
                    if j == nb - 1 {
                        b[msg_len - j * RATE_SHAKE256] ^= 0x1f;
                        b[RATE_SHAKE256 - 1] ^= 0x80;
                    }
                    for (w, c) in s.iter_mut().zip(b.as_chunks::<8>().0) {
                        *w ^= u64::from_le_bytes(*c);
                    }
                }
                keccak::permute_batch(&mut st[..lanes]);
            }
            for (o, s) in out.iter_mut().zip(st.iter()) {
                *o = squeeze(s);
            }
        }
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg: &[&[u8]]) -> [u8; N] {
        let mut h = Sponge::shake256();
        h.update(sk_prf);
        h.update(opt_rand);
        for m in msg {
            h.update(m);
        }
        let mut out = [0u8; N];
        h.finalize_into(&mut out);
        out
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg: &[&[u8]], out: &mut [u8]) {
        let mut h = Sponge::shake256();
        h.update(r);
        h.update(pk_seed);
        h.update(pk_root);
        for m in msg {
            h.update(m);
        }
        h.finalize_into(out);
    }
}
