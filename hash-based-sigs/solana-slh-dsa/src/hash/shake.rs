//! SHAKE256 instantiation of the tweakable hashes (FIPS 205 section 11.1).

use super::{Hasher, CHUNK};
use crate::adrs::Adrs;
use crate::keccak::{self, Sponge, RATE_SHAKE256};

pub struct Shake<const N: usize> {
    pk_seed: [u8; N],
}

/// Builds the padded single-block sponge input `pk_seed || adrs || parts...` as Keccak lanes.
#[inline(always)]
fn absorb_block<const N: usize>(pk_seed: &[u8; N], adrs: &Adrs, parts: &[&[u8]]) -> [u64; 25] {
    let mut b = [0u8; RATE_SHAKE256];
    b[..N].copy_from_slice(pk_seed);
    b[N..N + 32].copy_from_slice(&adrs.to_bytes());
    let mut o = N + 32;
    for p in parts {
        b[o..o + p.len()].copy_from_slice(p);
        o += p.len();
    }
    b[o] = 0x1f;
    b[RATE_SHAKE256 - 1] |= 0x80;
    let mut st = [0u64; 25];
    for (s, c) in st.iter_mut().zip(b.as_chunks::<8>().0) {
        *s = u64::from_le_bytes(*c);
    }
    st
}

#[inline(always)]
fn squeeze<const N: usize>(st: &[u64; 25]) -> [u8; N] {
    let mut full = [0u8; 40];
    for (c, s) in full.as_chunks_mut::<8>().0.iter_mut().zip(st.iter()) {
        c.copy_from_slice(&s.to_le_bytes());
    }
    full[..N].try_into().unwrap()
}

impl<const N: usize> Hasher<N> for Shake<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self { pk_seed: *pk_seed }
    }

    fn prf(&self, sk_seed: &[u8; N], adrs: &[Adrs], out: &mut [[u8; N]]) {
        for (a, o) in adrs.chunks(CHUNK).zip(out.chunks_mut(CHUNK)) {
            let mut st = [[0u64; 25]; CHUNK];
            for (s, a) in st.iter_mut().zip(a) {
                *s = absorb_block(&self.pk_seed, a, &[sk_seed]);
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
                *s = absorb_block(&self.pk_seed, a, &[d]);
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
                *s = absorb_block(&self.pk_seed, a, &[&c[0], &c[1]]);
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
