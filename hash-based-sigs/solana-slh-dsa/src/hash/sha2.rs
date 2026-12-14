//! SHA-2 instantiation of the tweakable hashes (FIPS 205 section 11.2).

use super::{fill, Hasher, CHUNK};
use crate::adrs::Adrs;
use crate::sha2::{self, Digest, Sha256, Sha512};

/// `N == 16` uses SHA-256 throughout; larger `N` uses SHA-256 for F/PRF and SHA-512 for H/T_l.
pub struct Sha2<const N: usize> {
    s256: [u32; 8],
    s512: [u64; 8],
}

#[inline(always)]
fn block256(adrs: &Adrs, parts: &[&[u8]]) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..22].copy_from_slice(&adrs.compressed());
    let mut o = 22;
    for p in parts {
        b[o..o + p.len()].copy_from_slice(p);
        o += p.len();
    }
    b[o] = 0x80;
    b[56..].copy_from_slice(&(((64 + o) * 8) as u64).to_be_bytes());
    b
}

#[inline(always)]
fn block512(adrs: &Adrs, parts: &[&[u8]]) -> [u8; 128] {
    let mut b = [0u8; 128];
    b[..22].copy_from_slice(&adrs.compressed());
    let mut o = 22;
    for p in parts {
        b[o..o + p.len()].copy_from_slice(p);
        o += p.len();
    }
    b[o] = 0x80;
    b[112..].copy_from_slice(&(((128 + o) * 8) as u128).to_be_bytes());
    b
}

#[inline(always)]
fn words256<const N: usize>(st: &[u32; 8]) -> [u8; N] {
    let mut full = [0u8; 32];
    for (i, w) in st.iter().enumerate() {
        full[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    full[..N].try_into().unwrap()
}

#[inline(always)]
fn words512<const N: usize>(st: &[u64; 8]) -> [u8; N] {
    let mut full = [0u8; 64];
    for (i, w) in st.iter().enumerate() {
        full[8 * i..8 * i + 8].copy_from_slice(&w.to_be_bytes());
    }
    full[..N].try_into().unwrap()
}

impl<const N: usize> Sha2<N> {
    fn hash256_blocks(&self, blocks: &[[u8; 64]], out: &mut [[u8; N]]) {
        let mut st = [[0u32; 8]; CHUNK];
        sha2::compress256_batch(&self.s256, blocks, &mut st[..blocks.len()]);
        for (o, s) in out.iter_mut().zip(st.iter()) {
            *o = words256(s);
        }
        // The outputs of `PRF` and of `F` on secret chain values.
        crate::secret::wipe_nodes(&mut st);
    }
}

/// Multi-message `T_l` on one SHA-2 variant: `$block` bytes per block, `$lenbytes`-byte length
/// field, `$each` compresses per-lane states.
macro_rules! t_batch_impl {
    ($adrs:ident, $data:ident, $out:ident, $mid:expr, $block:expr, $lenbytes:expr, $each:path, $words:ident) => {{
        let len = $data.len() / $adrs.len() * N;
        // Message after the `PK.seed` block: ADRSc || data, then padding.
        let msg_len = 22 + len;
        let nb = (msg_len + 1 + $lenbytes).div_ceil($block);
        let bits = (($block + msg_len) * 8) as u128;
        for ((ad, data), out) in $adrs.chunks(CHUNK).zip($data.chunks(CHUNK * len / N)).zip($out.chunks_mut(CHUNK)) {
            let lanes = ad.len();
            let mut st = [$mid; CHUNK];
            let heads: [[u8; 22]; CHUNK] =
                core::array::from_fn(|i| if i < lanes { ad[i].compressed() } else { [0; 22] });
            let mut blocks = [[0u8; $block]; CHUNK];
            for j in 0..nb {
                for (i, b) in blocks[..lanes].iter_mut().enumerate() {
                    *b = [0; $block];
                    fill(b, j * $block, &heads[i], data[i * len / N..(i + 1) * len / N].as_flattened());
                    if (j * $block..(j + 1) * $block).contains(&msg_len) {
                        b[msg_len - j * $block] = 0x80;
                    }
                    if j == nb - 1 {
                        b[$block - $lenbytes..].copy_from_slice(&bits.to_be_bytes()[16 - $lenbytes..]);
                    }
                }
                $each(&mut st[..lanes], &blocks[..lanes]);
            }
            for (o, s) in out.iter_mut().zip(st.iter()) {
                *o = $words(s);
            }
        }
    }};
}

impl<const N: usize> Hasher<N> for Sha2<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut s256 = Sha256::IV;
        let mut b = [0u8; 64];
        b[..N].copy_from_slice(pk_seed);
        sha2::compress256(&mut s256, &b);
        let mut s512 = Sha512::IV;
        if N > 16 {
            let mut b = [0u8; 128];
            b[..N].copy_from_slice(pk_seed);
            sha2::compress512(&mut s512, &b);
        }
        Self { s256, s512 }
    }

    fn prf(&self, sk_seed: &[u8; N], adrs: &[Adrs], out: &mut [[u8; N]]) {
        for (a, o) in adrs.chunks(CHUNK).zip(out.chunks_mut(CHUNK)) {
            let mut blocks = [[0u8; 64]; CHUNK];
            for (b, a) in blocks.iter_mut().zip(a) {
                *b = block256(a, &[sk_seed]);
            }
            self.hash256_blocks(&blocks[..a.len()], o);
            crate::secret::wipe_nodes(&mut blocks);
        }
    }

    fn f(&self, adrs: &[Adrs], data: &mut [[u8; N]]) {
        for (a, d) in adrs.chunks(CHUNK).zip(data.chunks_mut(CHUNK)) {
            let mut blocks = [[0u8; 64]; CHUNK];
            for ((b, a), d) in blocks.iter_mut().zip(a).zip(d.iter()) {
                *b = block256(a, &[d]);
            }
            self.hash256_blocks(&blocks[..a.len()], d);
            // The blocks hold secret chain values and `FORS` leaves.
            crate::secret::wipe_nodes(&mut blocks);
        }
    }

    fn h(&self, adrs: &[Adrs], children: &[[u8; N]], out: &mut [[u8; N]]) {
        for ((a, c), o) in adrs.chunks(CHUNK).zip(children.chunks(2 * CHUNK)).zip(out.chunks_mut(CHUNK)) {
            if N == 16 {
                let mut blocks = [[0u8; 64]; CHUNK];
                for ((b, a), c) in blocks.iter_mut().zip(a).zip(c.as_chunks::<2>().0) {
                    *b = block256(a, &[&c[0], &c[1]]);
                }
                self.hash256_blocks(&blocks[..a.len()], o);
            } else {
                let mut blocks = [[0u8; 128]; CHUNK];
                for ((b, a), c) in blocks.iter_mut().zip(a).zip(c.as_chunks::<2>().0) {
                    *b = block512(a, &[&c[0], &c[1]]);
                }
                let mut st = [[0u64; 8]; CHUNK];
                sha2::compress512_batch(&self.s512, &blocks[..a.len()], &mut st[..a.len()]);
                for (o, s) in o.iter_mut().zip(st.iter()) {
                    *o = words512(s);
                }
            }
        }
    }

    fn t(&self, adrs: &Adrs, data: &[[u8; N]]) -> [u8; N] {
        let mut out = [0u8; N];
        if N == 16 {
            let mut h = Sha256::from_state(self.s256, 64);
            h.update(&adrs.compressed());
            for d in data {
                h.update(d);
            }
            h.finalize_into(&mut out);
        } else {
            let mut h = Sha512::from_state(self.s512, 128);
            h.update(&adrs.compressed());
            for d in data {
                h.update(d);
            }
            h.finalize_into(&mut out);
        }
        out
    }

    fn t_batch(&self, adrs: &[Adrs], data: &[[u8; N]], out: &mut [[u8; N]]) {
        if N == 16 {
            t_batch_impl!(adrs, data, out, self.s256, 64, 8, sha2::compress256_each, words256);
        } else {
            t_batch_impl!(adrs, data, out, self.s512, 128, 16, sha2::compress512_each, words512);
        }
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg: &[&[u8]]) -> [u8; N] {
        let mut parts = [&opt_rand[..]; 8];
        assert!(msg.len() < 8);
        for (p, m) in parts[1..].iter_mut().zip(msg) {
            *p = m;
        }
        let parts = &parts[..1 + msg.len()];
        let mut out = [0u8; N];
        if N == 16 {
            sha2::hmac::<Sha256>(sk_prf, parts, &mut out);
        } else {
            sha2::hmac::<Sha512>(sk_prf, parts, &mut out);
        }
        out
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg: &[&[u8]], out: &mut [u8]) {
        fn run<D: Digest>(r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
            let mut inner = D::new();
            inner.update(r);
            inner.update(pk_seed);
            inner.update(pk_root);
            for m in msg {
                inner.update(m);
            }
            let mut digest = [0u8; 64];
            inner.finalize_into(&mut digest[..D::OUT]);
            sha2::mgf1::<D>(&[r, pk_seed, &digest[..D::OUT]], out);
        }
        if N == 16 {
            run::<Sha256>(r, pk_seed, pk_root, msg, out);
        } else {
            run::<Sha512>(r, pk_seed, pk_root, msg, out);
        }
    }
}
