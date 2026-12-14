//! The SLH-DSA core (FIPS 205 algorithms 1-21), generic over the hash instantiation and the
//! parameter set. All independent hash calls are batched through [`Hasher`].

use crate::adrs::*;
use crate::hash::Hasher;
use crate::pool::par_for;
use core::marker::PhantomData;
use std::sync::Mutex;

const W: usize = 16;
const MAX_LEN: usize = 67;
/// WOTS+ leaves generated per batch (so each batch hashes `LEAF_BATCH * len` chains at once, and
/// `LEAF_BATCH` public-key compressions `T_l` side by side). x86-64 uses 8 to fill the 8-lane
/// AVX-512 SHA-512 and Keccak kernels in `T_l`.
#[cfg(target_arch = "x86_64")]
const LEAF_BATCH: usize = 8;
#[cfg(not(target_arch = "x86_64"))]
const LEAF_BATCH: usize = 4;
/// FORS leaves generated per batch. Each batch is reduced to one node by `H` calls on 1/2, 1/4, ...
/// of it, and the 8-lane x86-64 kernels pad every call to a multiple of 8, so x86-64 uses large
/// batches to keep the under-filled top levels rare.
#[cfg(target_arch = "x86_64")]
const FORS_BATCH: usize = 64;
#[cfg(not(target_arch = "x86_64"))]
const FORS_BATCH: usize = 16;
const MAX_CHUNK: usize = if FORS_BATCH > LEAF_BATCH { FORS_BATCH } else { LEAF_BATCH };
/// Lanes advanced together when verifying WOTS+ chains (a multiple of every backend's width).
const CHAIN_LANES: usize = 16;
/// Largest authentication path of any tree (FORS `A` <= 14, XMSS height <= 9).
const MAX_AUTH: usize = 16;
/// Most subtrees one XMSS tree is split into (`2^s` with `HP - s >= 1`, `HP <= 9`).
const MAX_SUBTREES: usize = 256;

/// Authentication path buffer.
type Auth<const N: usize> = [[u8; N]; MAX_AUTH];
/// All `W` values of every WOTS+ chain of one leaf (`chain[c][j]` is `c`'s value after `j` steps).
/// A signature picks `chain[c][digit_c]`, so signing needs no extra hashing for it.
type ChainValues<const N: usize> = Box<[[[u8; N]; W]; MAX_LEN]>;
/// Result of one hypertree subtree job: its root, the (partial) authentication path and, if the
/// signing leaf lies inside, the chain values of that leaf.
type SubtreeOut<const N: usize> = ([u8; N], Auth<N>, Option<ChainValues<N>>);
/// Result of one FORS tree job: secret leaf value, authentication path and root.
type ForsOut<const N: usize> = ([u8; N], Auth<N>, [u8; N]);

/// Shape of a Merkle tree handled by [`Slh::treehash`].
struct TreeSpec {
    /// Address template carrying layer/tree/type/keypair; height and index are filled in per node.
    base: Adrs,
    height: usize,
    /// Leaves generated per batch (a power of two).
    chunk: usize,
    /// Global index of this tree's first leaf (non-zero for FORS trees), so that node indices at
    /// height `z` are `(offset >> z) + local`.
    offset: usize,
    /// Leaf whose authentication path is collected, if any.
    target: Option<usize>,
}

pub struct Slh<S, const N: usize, const H: usize, const D: usize, const A: usize, const K: usize, const M: usize>(
    PhantomData<S>,
);

#[inline(always)]
fn nodes<const N: usize>(bytes: &[u8]) -> &[[u8; N]] {
    bytes.as_chunks::<N>().0
}

#[inline(always)]
fn nodes_mut<const N: usize>(bytes: &mut [u8]) -> &mut [[u8; N]] {
    bytes.as_chunks_mut::<N>().0
}

/// `base_w` of the message plus checksum digits (algorithm 7 / 8 steps 1-9), `2N + 3` digits.
fn wots_digits<const N: usize>(msg: &[u8; N]) -> [u8; MAX_LEN] {
    let mut d = [0u8; MAX_LEN];
    let mut csum = 0u32;
    for (i, b) in msg.iter().enumerate() {
        d[2 * i] = b >> 4;
        d[2 * i + 1] = b & 15;
        csum += 30 - (d[2 * i] + d[2 * i + 1]) as u32;
    }
    d[2 * N] = (csum >> 8) as u8 & 15;
    d[2 * N + 1] = (csum >> 4) as u8 & 15;
    d[2 * N + 2] = csum as u8 & 15;
    d
}

impl<S: Hasher<N>, const N: usize, const H: usize, const D: usize, const A: usize, const K: usize, const M: usize>
    Slh<S, N, H, D, A, K, M>
{
    pub const HP: usize = H / D;
    pub const LEN: usize = 2 * N + 3;
    pub const PK_LEN: usize = 2 * N;
    pub const SK_LEN: usize = 4 * N;
    pub const FORS_SIG_LEN: usize = K * (A + 1) * N;
    pub const XMSS_SIG_LEN: usize = (Self::LEN + Self::HP) * N;
    pub const SIG_LEN: usize = N + Self::FORS_SIG_LEN + D * Self::XMSS_SIG_LEN;

    /// Runs `chains` where chain `i` advances from step `start[i]` for `steps[i]` steps.
    ///
    /// The chains have different lengths, so rather than hashing step by step (where early steps
    /// have few active chains) this keeps [`CHAIN_LANES`] lanes busy: every call advances each
    /// lane by one step, and a finished chain's lane is refilled from a queue ordered longest
    /// first, so the last calls are not left with a single long chain.
    fn chains(hs: &S, base: &Adrs, data: &mut [[u8; N]], start: &[u8], steps: &[u8]) {
        let mut queue = [0usize; MAX_LEN];
        let mut queued = 0;
        for s in (1..W as u8).rev() {
            for (i, _) in steps.iter().enumerate().filter(|&(_, &st)| st == s) {
                queue[queued] = i;
                queued += 1;
            }
        }
        let mut chain = [0usize; CHAIN_LANES];
        let mut left = [0u8; CHAIN_LANES];
        let mut ad = [Adrs::default(); CHAIN_LANES];
        let mut val = [[0u8; N]; CHAIN_LANES];
        let (mut next, mut active) = (0, 0);
        loop {
            while active < CHAIN_LANES && next < queued {
                let i = queue[next];
                next += 1;
                chain[active] = i;
                left[active] = steps[i];
                ad[active] = *base;
                ad[active].set_chain(i as u32);
                ad[active].set_hash(start[i] as u32);
                val[active] = data[i];
                active += 1;
            }
            if active == 0 {
                return;
            }
            hs.f(&ad[..active], &mut val[..active]);
            // Advance every lane; a finished one takes the last active lane's place.
            let mut k = 0;
            while k < active {
                left[k] -= 1;
                if left[k] == 0 {
                    data[chain[k]] = val[k];
                    active -= 1;
                    (chain[k], left[k], ad[k], val[k]) = (chain[active], left[active], ad[active], val[active]);
                } else {
                    let hash = ad[k].0[7];
                    ad[k].set_hash(hash + 1);
                    k += 1;
                }
            }
        }
    }

    /// Public-key leaves `start..start + out.len()` of one XMSS tree (algorithm 6, batched).
    /// If `capture` names a leaf in this range, all values of its chains are stored.
    fn wots_leaves(
        hs: &S,
        sk_seed: &[u8; N],
        (layer, tree): (u32, u64),
        start: usize,
        out: &mut [[u8; N]],
        mut capture: Option<(usize, &mut ChainValues<N>)>,
    ) {
        let len = Self::LEN;
        let total = len * out.len();
        let mut ad = [Adrs::default(); LEAF_BATCH * MAX_LEN];
        let mut buf = [[0u8; N]; LEAF_BATCH * MAX_LEN];
        for l in 0..out.len() {
            for c in 0..len {
                let a = &mut ad[l * len + c];
                *a = Adrs::new(layer, tree, WOTS_PRF);
                a.set_keypair((start + l) as u32);
                a.set_chain(c as u32);
            }
        }
        hs.prf(sk_seed, &ad[..total], &mut buf[..total]);
        for l in 0..out.len() {
            for c in 0..len {
                let a = &mut ad[l * len + c];
                *a = Adrs::new(layer, tree, WOTS_HASH);
                a.set_keypair((start + l) as u32);
                a.set_chain(c as u32);
            }
        }
        // The captured leaf is public (it is the signing leaf index); its slot within this batch.
        let slot = capture.as_ref().and_then(|(leaf, _)| leaf.checked_sub(start)).filter(|l| *l < out.len());
        let mut record = |step: usize, buf: &[[u8; N]]| {
            if let (Some(l), Some((_, cap))) = (slot, capture.as_mut()) {
                for c in 0..len {
                    cap[c][step] = buf[l * len + c];
                }
            }
        };
        record(0, &buf);
        for j in 0..(W - 1) as u32 {
            for a in ad[..total].iter_mut() {
                a.set_hash(j);
            }
            hs.f(&ad[..total], &mut buf[..total]);
            record(j as usize + 1, &buf);
        }
        let mut pk = [Adrs::default(); LEAF_BATCH];
        for (l, a) in pk[..out.len()].iter_mut().enumerate() {
            *a = Adrs::new(layer, tree, WOTS_PK);
            a.set_keypair((start + l) as u32);
        }
        hs.t_batch(&pk[..out.len()], &buf[..total], out);
        // `buf` held `PRF` outputs and chain values derived from them.
        crate::secret::wipe_nodes(&mut buf[..total]);
    }

    /// WOTS+ signature (algorithm 8): picks each chain's value at its message digit from the values
    /// recorded while generating the leaf. No hashing, so signing work cannot depend on the message.
    fn wots_select(chains: &ChainValues<N>, msg: &[u8; N], sig: &mut [[u8; N]]) {
        let digits = wots_digits(msg);
        for (c, out) in sig.iter_mut().enumerate() {
            // `digits` are public: they are the signature's chain lengths.
            *out = chains[c][digits[c] as usize];
        }
    }

    fn wots_pk_from_sig(hs: &S, layer: u32, tree: u64, keypair: u32, sig: &[[u8; N]], msg: &[u8; N]) -> [u8; N] {
        let len = Self::LEN;
        let digits = wots_digits(msg);
        let mut steps = [0u8; MAX_LEN];
        for i in 0..len {
            steps[i] = (W - 1) as u8 - digits[i];
        }
        let mut buf = [[0u8; N]; MAX_LEN];
        buf[..len].copy_from_slice(sig);
        let mut base = Adrs::new(layer, tree, WOTS_HASH);
        base.set_keypair(keypair);
        Self::chains(hs, &base, &mut buf[..len], &digits, &steps);
        let mut pk = Adrs::new(layer, tree, WOTS_PK);
        pk.set_keypair(keypair);
        hs.t(&pk, &buf[..len])
    }

    /// Computes the root of a `2^height` tree whose leaves come from `leaf_fn`, optionally
    /// collecting the authentication path of the target leaf into `auth`.
    fn treehash(
        hs: &S,
        spec: &TreeSpec,
        auth: &mut [[u8; N]],
        mut leaf_fn: impl FnMut(usize, &mut [[u8; N]]),
    ) -> [u8; N] {
        let TreeSpec { base, height, chunk, offset, target } = spec;
        let (base, height, offset, target) = (base, *height, *offset, *target);
        let chunk = (*chunk).min(1 << height);
        let mut stack = [[0u8; N]; 24];
        let mut stack_h = [0usize; 24];
        let mut sp = 0;
        let mut buf = [[0u8; N]; MAX_CHUNK];
        let mut tmp = [[0u8; N]; MAX_CHUNK / 2];
        let mut ad = [Adrs::default(); MAX_CHUNK / 2];

        for start in (0..1usize << height).step_by(chunk) {
            leaf_fn(start, &mut buf[..chunk]);
            let mut cnt = chunk;
            let mut z = 0;
            loop {
                if let Some(t) = target {
                    let sib = (t >> z) ^ 1;
                    let first = start >> z;
                    if sib >= first && sib < first + cnt {
                        auth[z] = buf[sib - first];
                    }
                }
                if cnt == 1 {
                    break;
                }
                let half = cnt / 2;
                for (j, a) in ad[..half].iter_mut().enumerate() {
                    *a = *base;
                    a.set_height(z as u32 + 1);
                    a.set_index(((offset >> (z + 1)) + (start >> (z + 1)) + j) as u32);
                }
                hs.h(&ad[..half], &buf[..cnt], &mut tmp[..half]);
                buf[..half].copy_from_slice(&tmp[..half]);
                cnt = half;
                z += 1;
            }
            let mut node = buf[0];
            let mut idx = start >> z;
            while sp > 0 && stack_h[sp - 1] == z {
                sp -= 1;
                let pair = [stack[sp], node];
                let mut a = *base;
                a.set_height(z as u32 + 1);
                a.set_index(((offset >> (z + 1)) + (idx >> 1)) as u32);
                let mut out = [[0u8; N]; 1];
                hs.h(&[a], &pair, &mut out);
                node = out[0];
                z += 1;
                idx >>= 1;
                if let Some(t) = target {
                    if (t >> z) ^ 1 == idx && z < height {
                        auth[z] = node;
                    }
                }
            }
            if z == height {
                return node;
            }
            stack[sp] = node;
            stack_h[sp] = z;
            sp += 1;
        }
        unreachable!("tree height must be >= 1")
    }

    /// Subtree `q` of `2^s` equal subtrees of one XMSS tree: its root, plus the authentication
    /// path (levels below the subtree root) of `target` if that leaf lies inside it.
    fn xmss_subtree(
        hs: &S,
        sk_seed: &[u8; N],
        (layer, tree): (u32, u64),
        (s, q): (usize, usize),
        target: Option<usize>,
    ) -> SubtreeOut<N> {
        let height = Self::HP - s;
        let offset = q << height;
        let spec = TreeSpec {
            base: Adrs::new(layer, tree, TREE),
            height,
            chunk: LEAF_BATCH,
            offset,
            target: target.filter(|t| t >> height == q).map(|t| t - offset),
        };
        let mut auth = [[0u8; N]; MAX_AUTH];
        // SAFETY: all-zero bytes are a valid `[[[u8; N]; W]; MAX_LEN]`.
        let mut chains: Option<ChainValues<N>> = spec.target.map(|_| unsafe { Box::new_zeroed().assume_init() });
        let local_target = spec.target;
        let root = Self::treehash(hs, &spec, &mut auth, |start, out| {
            let capture = chains.as_mut().zip(local_target).map(|(c, t)| (offset + t, c));
            Self::wots_leaves(hs, sk_seed, (layer, tree), offset + start, out, capture)
        });
        (root, auth, chains)
    }

    /// Joins the `2^s` subtree roots into the tree root, recording `target`'s siblings on the way.
    fn combine_subtrees(
        hs: &S,
        (layer, tree): (u32, u64),
        s: usize,
        roots: &[[u8; N]],
        target: usize,
        auth: &mut [[u8; N]],
    ) -> [u8; N] {
        let mut cur = [[0u8; N]; MAX_SUBTREES];
        let mut next = [[0u8; N]; MAX_SUBTREES / 2];
        let mut ad = [Adrs::default(); MAX_SUBTREES / 2];
        cur[..roots.len()].copy_from_slice(roots);
        let mut cnt = roots.len();
        for lvl in 0..s {
            let z = Self::HP - s + lvl;
            auth[z] = cur[(target >> z) ^ 1];
            for (j, a) in ad[..cnt / 2].iter_mut().enumerate() {
                *a = Adrs::new(layer, tree, TREE);
                a.set_height(z as u32 + 1);
                a.set_index(j as u32);
            }
            hs.h(&ad[..cnt / 2], &cur[..cnt], &mut next[..cnt / 2]);
            cnt /= 2;
            cur[..cnt].copy_from_slice(&next[..cnt]);
        }
        cur[0]
    }

    /// Number of bits to split each XMSS tree by so that `threads` workers stay busy.
    fn split_bits(threads: usize) -> usize {
        let threads = if threads == 0 { crate::pool::max_threads() } else { threads };
        let mut s = 0;
        if threads > 1 {
            while (D << s) < 8 * threads && Self::HP >= s + 2 {
                s += 1;
            }
        }
        s
    }

    /// Root of the XMSS tree `(layer, tree)`.
    fn xmss_root(hs: &S, sk_seed: &[u8; N], at: (u32, u64), threads: usize) -> [u8; N] {
        let s = Self::split_bits(threads);
        let outs: Vec<Mutex<[u8; N]>> = (0..1 << s).map(|_| Mutex::new([0; N])).collect();
        par_for(threads, 1 << s, &|q| {
            *outs[q].lock().unwrap() = Self::xmss_subtree(hs, sk_seed, at, (s, q), None).0;
        });
        let roots: Vec<[u8; N]> = outs.into_iter().map(|m| m.into_inner().unwrap()).collect();
        Self::combine_subtrees(hs, at, s, &roots, 0, &mut [[0; N]; MAX_AUTH])
    }

    /// Splits the `H_msg` digest into FORS message bytes, tree index and leaf index.
    fn split_digest(digest: &[u8]) -> (&[u8], u64, u32) {
        let md_len = (K * A).div_ceil(8);
        let tree_bits = H - Self::HP;
        let tree_len = tree_bits.div_ceil(8);
        let leaf_len = Self::HP.div_ceil(8);
        let (md, rest) = digest.split_at(md_len);
        let tree = rest[..tree_len].iter().fold(0u64, |a, &b| (a << 8) | b as u64);
        let tree = if tree_bits < 64 { tree & ((1u64 << tree_bits) - 1) } else { tree };
        let leaf = rest[tree_len..tree_len + leaf_len].iter().fold(0u64, |a, &b| (a << 8) | b as u64);
        (md, tree, (leaf & ((1u64 << Self::HP) - 1)) as u32)
    }

    /// `message_to_indices`: `K` values of `A` bits each, most significant bit first.
    fn fors_indices(md: &[u8]) -> [usize; 35] {
        let mut out = [0usize; 35];
        let mut bit = 0;
        for o in out.iter_mut().take(K) {
            for _ in 0..A {
                *o = (*o << 1) | ((md[bit / 8] >> (7 - bit % 8)) & 1) as usize;
                bit += 1;
            }
        }
        out
    }

    /// FORS tree `t` (algorithm 16 for one tree): the secret leaf value `sk` at `index`, its
    /// authentication path and the tree root.
    fn fors_tree(hs: &S, sk_seed: &[u8; N], (tree, keypair): (u64, u32), t: usize, index: usize) -> ForsOut<N> {
        let mut base = Adrs::new(0, tree, FORS_TREE);
        base.set_keypair(keypair);
        let offset = t << A;
        let spec = TreeSpec { base, height: A, chunk: FORS_BATCH, offset, target: Some(index) };
        let mut sk_found = [0u8; N];
        let mut auth = [[0u8; N]; MAX_AUTH];
        let root = Self::treehash(hs, &spec, &mut auth, |start, out| {
            let cnt = out.len();
            let mut ad = [Adrs::default(); FORS_BATCH];
            for (j, a) in ad[..cnt].iter_mut().enumerate() {
                *a = Adrs::new(0, tree, FORS_PRF);
                a.set_keypair(keypair);
                a.set_index((offset + start + j) as u32);
            }
            hs.prf(sk_seed, &ad[..cnt], out);
            // `index` is public (it is revealed by the signature).
            if (start..start + cnt).contains(&index) {
                sk_found = out[index - start];
            }
            for (j, a) in ad[..cnt].iter_mut().enumerate() {
                *a = Adrs::new(0, tree, FORS_TREE);
                a.set_keypair(keypair);
                a.set_index((offset + start + j) as u32);
            }
            hs.f(&ad[..cnt], out);
        });
        (sk_found, auth, root)
    }

    /// Algorithm 17, batched across the `K` trees.
    fn fors_pk_from_sig(hs: &S, sig: &[u8], md: &[u8], tree: u64, keypair: u32) -> [u8; N] {
        let indices = Self::fors_indices(md);
        let mut node = [[0u8; N]; 35];
        let mut ad = [Adrs::default(); 35];
        for t in 0..K {
            node[t].copy_from_slice(&sig[t * (A + 1) * N..t * (A + 1) * N + N]);
            ad[t] = Adrs::new(0, tree, FORS_TREE);
            ad[t].set_keypair(keypair);
            ad[t].set_index(((t << A) + indices[t]) as u32);
        }
        hs.f(&ad[..K], &mut node[..K]);
        let mut pairs = [[0u8; N]; 70];
        let mut out = [[0u8; N]; 35];
        for j in 0..A {
            for t in 0..K {
                let auth: &[u8; N] = sig[t * (A + 1) * N + (1 + j) * N..][..N].try_into().unwrap();
                if (indices[t] >> j) & 1 == 0 {
                    pairs[2 * t] = node[t];
                    pairs[2 * t + 1] = *auth;
                } else {
                    pairs[2 * t] = *auth;
                    pairs[2 * t + 1] = node[t];
                }
                ad[t].set_height(j as u32 + 1);
                ad[t].set_index((((t << A) + indices[t]) >> (j + 1)) as u32);
            }
            hs.h(&ad[..K], &pairs[..2 * K], &mut out[..K]);
            node[..K].copy_from_slice(&out[..K]);
        }
        let mut ra = Adrs::new(0, tree, FORS_ROOTS);
        ra.set_keypair(keypair);
        hs.t(&ra, &node[..K])
    }

    pub fn keygen(sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N], threads: usize) -> ([u8; 128], [u8; 64]) {
        let hs = S::new(pk_seed);
        let root = Self::xmss_root(&hs, sk_seed, (D as u32 - 1, 0), threads);
        let mut sk = [0u8; 128];
        let mut pk = [0u8; 64];
        for (i, part) in [sk_seed, sk_prf, pk_seed, &root].iter().enumerate() {
            sk[i * N..(i + 1) * N].copy_from_slice(*part);
        }
        pk[..N].copy_from_slice(pk_seed);
        pk[N..2 * N].copy_from_slice(&root);
        (sk, pk)
    }

    /// Algorithm 19 on an already-assembled `M'` (given as concatenated parts).
    ///
    /// Everything that depends on the secret key is independent work: the FORS trees and all
    /// hypertree subtrees depend only on the (public) digest indices, so they run in one parallel
    /// phase. Subtree jobs also record the chain values of the signing leaf, so the WOTS+
    /// signatures (which need the roots of the layer below) are plain lookups afterwards.
    ///
    /// Control flow and memory indices depend only on public data (parameters, message length and
    /// the digest-derived tree/leaf/FORS indices, all of which the signature reveals).
    pub fn sign(sk: &[u8], msg: &[&[u8]], opt_rand: Option<&[u8]>, sig: &mut [u8], threads: usize) {
        assert_eq!(sk.len(), Self::SK_LEN);
        assert_eq!(sig.len(), Self::SIG_LEN);
        let sk = nodes::<N>(sk);
        let (sk_seed, sk_prf, pk_seed, pk_root) = (&sk[0], &sk[1], &sk[2], &sk[3]);
        let hs = S::new(pk_seed);
        let opt: &[u8; N] = opt_rand.map_or(pk_seed, |r| r.try_into().unwrap());
        let r = S::prf_msg(sk_prf, opt, msg);
        let mut digest = [0u8; 64];
        S::h_msg(&r, pk_seed, pk_root, msg, &mut digest[..M]);
        let (md, tree0, leaf0) = Self::split_digest(&digest[..M]);
        sig[..N].copy_from_slice(&r);

        // (tree, leaf) of the signing path at each hypertree layer.
        let mut path = [(0u64, 0usize); D];
        let (mut tree, mut leaf) = (tree0, leaf0 as usize);
        for p in path.iter_mut() {
            *p = (tree, leaf);
            leaf = (tree & ((1 << Self::HP) - 1)) as usize;
            tree >>= Self::HP;
        }

        let indices = Self::fors_indices(md);
        let s = Self::split_bits(threads);
        let nsub = 1usize << s;
        // Phase A. Hypertree subtrees are the heaviest jobs, so they go first.
        let n_jobs = D * nsub + K;
        let subs: Vec<Mutex<SubtreeOut<N>>> =
            (0..D * nsub).map(|_| Mutex::new(([0; N], [[0; N]; MAX_AUTH], None))).collect();
        let fors: Vec<Mutex<ForsOut<N>>> = (0..K).map(|_| Mutex::new(([0; N], [[0; N]; MAX_AUTH], [0; N]))).collect();
        par_for(threads, n_jobs, &|job| {
            if job < D * nsub {
                let (layer, q) = (job / nsub, job % nsub);
                let (tree, leaf) = path[layer];
                *subs[job].lock().unwrap() = Self::xmss_subtree(&hs, sk_seed, (layer as u32, tree), (s, q), Some(leaf));
            } else {
                let t = job - D * nsub;
                *fors[t].lock().unwrap() = Self::fors_tree(&hs, sk_seed, (tree0, leaf0), t, indices[t]);
            }
        });

        // FORS signature and public key.
        let mut roots = [[0u8; N]; 35];
        let (fors_sig, ht_sig) = sig[N..].split_at_mut(Self::FORS_SIG_LEN);
        for (t, out) in fors.iter().enumerate() {
            let mut guard = out.lock().unwrap();
            let (mut sk_leaf, auth, root) = *guard;
            crate::secret::wipe(&mut guard.0);
            drop(guard);
            let dst = &mut fors_sig[t * (A + 1) * N..(t + 1) * (A + 1) * N];
            dst[..N].copy_from_slice(&sk_leaf);
            nodes_mut::<N>(&mut dst[N..]).copy_from_slice(&auth[..A]);
            crate::secret::wipe(&mut sk_leaf);
            roots[t] = root;
        }
        let mut ra = Adrs::new(0, tree0, FORS_ROOTS);
        ra.set_keypair(leaf0);
        let fors_pk = hs.t(&ra, &roots[..K]);

        // Join subtrees into per-layer roots and authentication paths, keeping the signing leaf's
        // chain values.
        let mut layer_root = [[0u8; N]; D];
        let mut layer_auth = [[[0u8; N]; MAX_AUTH]; D];
        let mut layer_chains: Vec<ChainValues<N>> = Vec::with_capacity(D);
        for layer in 0..D {
            let (tree, leaf) = path[layer];
            let height = Self::HP - s;
            {
                let mut mine = subs[layer * nsub + (leaf >> height)].lock().unwrap();
                layer_auth[layer][..height].copy_from_slice(&mine.1[..height]);
                layer_chains.push(mine.2.take().expect("signing leaf's subtree records its chains"));
            }
            let sub_roots: Vec<[u8; N]> = (0..nsub).map(|q| subs[layer * nsub + q].lock().unwrap().0).collect();
            layer_root[layer] =
                Self::combine_subtrees(&hs, (layer as u32, tree), s, &sub_roots, leaf, &mut layer_auth[layer]);
        }

        // The WOTS+ signature of layer j signs the root of layer j - 1 (the FORS pk for j = 0).
        for layer in 0..D {
            let msg = if layer == 0 { &fors_pk } else { &layer_root[layer - 1] };
            let xs = &mut ht_sig[layer * Self::XMSS_SIG_LEN..(layer + 1) * Self::XMSS_SIG_LEN];
            let (w, a) = xs.split_at_mut(Self::LEN * N);
            Self::wots_select(&layer_chains[layer], msg, nodes_mut(w));
            nodes_mut::<N>(a).copy_from_slice(&layer_auth[layer][..Self::HP]);
        }
        for chains in layer_chains.iter_mut() {
            crate::secret::wipe_nodes(chains.as_flattened_mut());
        }
    }

    /// Algorithm 20 on an already-assembled `M'`.
    pub fn verify(pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> bool {
        if pk.len() != Self::PK_LEN || sig.len() != Self::SIG_LEN {
            return false;
        }
        let pk = nodes::<N>(pk);
        let (pk_seed, pk_root) = (&pk[0], &pk[1]);
        let hs = S::new(pk_seed);
        let r: &[u8; N] = sig[..N].try_into().unwrap();
        let mut digest = [0u8; 64];
        S::h_msg(r, pk_seed, pk_root, msg, &mut digest[..M]);
        let (md, mut tree, mut leaf) = Self::split_digest(&digest[..M]);

        let (fors_sig, ht_sig) = sig[N..].split_at(Self::FORS_SIG_LEN);
        let mut node = Self::fors_pk_from_sig(&hs, fors_sig, md, tree, leaf);
        for layer in 0..D {
            let xs = &ht_sig[layer * Self::XMSS_SIG_LEN..(layer + 1) * Self::XMSS_SIG_LEN];
            let (wsig, auth) = xs.split_at(Self::LEN * N);
            let (l32, t) = (layer as u32, tree);
            node = Self::wots_pk_from_sig(&hs, l32, t, leaf, nodes(wsig), &node);
            let auth = nodes::<N>(auth);
            let mut a = Adrs::new(l32, t, TREE);
            for k in 0..Self::HP {
                a.set_height(k as u32 + 1);
                a.set_index(leaf >> (k + 1));
                let pair = if (leaf >> k) & 1 == 0 { [node, auth[k]] } else { [auth[k], node] };
                let mut out = [[0u8; N]; 1];
                hs.h(&[a], &pair, &mut out);
                node = out[0];
            }
            leaf = (tree & ((1 << Self::HP) - 1)) as u32;
            tree >>= Self::HP;
        }
        node == *pk_root
    }
}
