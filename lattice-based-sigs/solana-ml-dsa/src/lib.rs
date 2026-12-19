//! ML-DSA, the module-lattice-based digital signature algorithm of [FIPS 204].
//!
//! All three parameter sets are provided through the [`ParameterSet`] trait: [`MlDsa44`],
//! [`MlDsa65`] and [`MlDsa87`]. Keys are held in expanded form ([`SigningKey`], [`VerifyingKey`])
//! so that repeated operations with one key do not repeat the key-dependent precomputation.
//!
//! ```
//! use solana_ml_dsa::{MlDsa65, SigningKey, VerifyingKey};
//!
//! // Key generation gives the private key ready for signing and the public key as the byte
//! // string of the standard, which is how it travels.
//! let (signing_key, public_key) = SigningKey::<MlDsa65>::generate(&[7; 32]);
//! let signature = signing_key.sign(b"message", b"context", &[9; 32]).unwrap();
//!
//! let verifying_key = VerifyingKey::<MlDsa65>::from_bytes(&public_key);
//! assert!(verifying_key.verify(b"message", b"context", &signature).is_ok());
//! assert!(verifying_key.verify(b"other message", b"context", &signature).is_err());
//! ```
//!
//! # Randomness
//!
//! The crate has no random number generator. Key generation takes the 32-byte seed `xi` and
//! signing takes the 32 bytes `rnd` of the hedged variant; both must come from an approved
//! generator. [`SigningKey::sign_deterministic`] is the deterministic variant.
//!
//! # Constant time
//!
//! Signing and key generation execute no branch, memory access or variable-time instruction that
//! depends on secret data, with the exceptions the standard itself makes: the number of signing
//! attempts, which rejection test failed and on which polynomial, the rejected challenges, and
//! which samples were rejected while expanding the secret vectors. Verification handles public data only.
//!
//! On AArch64 these operations also set the CPU's data-independent timing mode (`PSTATE.DIT`) while
//! they run, because without it Apple silicon executes even branch-free code in data-dependent time.
//! Dropping a [`SigningKey`] wipes it outside that mode; the wipe only writes zeros.
//!
//! [FIPS 204]: https://doi.org/10.6028/NIST.FIPS.204

#![no_std]
// Chunk lengths here depend on the parameter set, which `as_chunks` cannot express.
#![allow(clippy::chunks_exact_to_as_chunks)]

/// Evaluates `$body` compiled for AVX2 on x86-64 CPUs that have it, so that the compiler
/// vectorizes its loops for 256-bit registers, and as it is elsewhere. Only the instructions
/// differ, so the body is constant time either way if it is at all.
macro_rules! vectorized {
    ($body:expr) => {{
        #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
        {
            #[target_feature(enable = "avx2")]
            unsafe fn avx2<R>(f: impl FnOnce() -> R) -> R {
                f()
            }
            // Always inlined, so that the body is compiled for the instructions of its caller.
            // Defined out here so that the body is not inside the `unsafe` block.
            let body = core::convert::identity(
                #[inline(always)]
                || $body,
            );
            if crate::x86::avx2_available() {
                // SAFETY: the CPU has AVX2.
                unsafe { avx2(body) }
            } else {
                // Through a function, because the closure may only be callable once.
                #[inline(always)]
                fn plain<R>(f: impl FnOnce() -> R) -> R {
                    f()
                }
                plain(body)
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(feature = "portable"))))]
        {
            $body
        }
    }};
}

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
mod aarch64;
mod ct;
mod dit;
mod encode;
mod field;
#[cfg(test)]
mod measure;
mod ntt;
mod params;
mod poly;
mod sample;
mod sparse;
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
mod x86;

#[cfg(feature = "ct-testing")]
#[doc(hidden)]
pub use ct::{classify, declassify};
pub use params::{ByteArray, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use {
    encode::packed_len,
    field::D,
    poly::{Poly, PolyArray},
    solana_keccak::Sponge,
    sparse::TableArray,
    zeroize::Zeroize,
};

/// Length of the key generation seed `xi` in bytes.
pub const SEED_LEN: usize = 32;
/// Length of the signing randomness `rnd` in bytes.
pub const RND_LEN: usize = 32;
/// Maximum length of a context string in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Length of the public key hash `tr` and of the message representative `mu`.
const HASH_LEN: usize = 64;

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The context string is longer than [`MAX_CONTEXT_LEN`] bytes.
    ContextTooLong,
    /// The signing key encoding holds a coefficient outside its range.
    MalformedSigningKey,
    /// The signature does not verify.
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ContextTooLong => "context string longer than 255 bytes",
            Self::MalformedSigningKey => "malformed signing key",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl core::error::Error for Error {}

/// SHAKE256 of the concatenation of `parts`.
fn hash(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Sponge::shake256();
    parts.iter().for_each(|p| xof.update(p));
    xof.squeeze(out);
}

/// The message representative `mu = H(tr || M')`, where `M'` is the concatenation of `message`.
fn message_representative(tr: &[u8], message: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut mu = [0; HASH_LEN];
    message_sponge(tr, message).squeeze(&mut mu);
    mu
}

/// The sponge that outputs the message representative, with its last permutation due.
fn message_sponge(tr: &[u8], message: &[&[u8]]) -> Sponge {
    let mut xof = Sponge::shake256();
    xof.update(tr);
    message.iter().for_each(|p| xof.update(p));
    xof.pad();
    xof
}

/// The domain separation prefix of the pure variant: `M' = 0 || len(ctx) || ctx || M`.
fn pure_prefix(context: &[u8]) -> Result<[u8; 2], Error> {
    let len = u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)?;
    Ok([0, len])
}

fn for_each(polys: &mut [Poly], f: impl Fn(&mut Poly)) {
    polys.iter_mut().for_each(f);
}

/// `w[i] = A[i] . v` for every row of the matrix, all in the transform domain.
fn matrix_mul<P: ParameterSet>(w: &mut [Poly], matrix: &[Poly], v: &[Poly]) {
    for (out, row) in w.iter_mut().zip(matrix.chunks_exact(P::L)) {
        ntt::dot(out, row, v);
    }
}

/// The outcome of one rejection test of the signing loop, which is public: the standard's
/// security argument has the signer reveal the number of attempts.
fn rejected(test: bool) -> bool {
    ct::declassify(&test);
    test
}

/// `tr = H(pk)`.
fn public_key_hash(pk: &[u8]) -> [u8; HASH_LEN] {
    let mut tr = [0; HASH_LEN];
    hash(&[pk], &mut tr);
    tr
}

/// An expanded ML-DSA private key.
///
/// The secret parts are wiped when the key is dropped.
pub struct SigningKey<P: ParameterSet> {
    /// The encoding `rho || K || tr || s1 || s2 || t0`.
    bytes: P::SigningKeyBytes,
    /// The public matrix `A`.
    matrix: P::Matrix,
    /// The secret vectors, prepared for multiplication by the challenge.
    s1: P::SecretL,
    s2: P::SecretK,
    /// The low part of `t`, in the transform domain.
    t0: P::VecK,
}

impl<P: ParameterSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        ct::wipe(self.bytes.as_mut());
        self.s1.as_mut().zeroize();
        self.s2.as_mut().zeroize();
        self.t0.as_mut().zeroize();
    }
}

impl<P: ParameterSet> SigningKey<P> {
    const ETA_LEN: usize = packed_len(encode::eta_bits::<P>());
    /// Offset of `s1` in the encoding.
    const S1_AT: usize = 64 + HASH_LEN;
    const S2_AT: usize = Self::S1_AT + P::L * Self::ETA_LEN;
    const T0_AT: usize = Self::S2_AT + P::K * Self::ETA_LEN;

    fn zeroed() -> Self {
        Self {
            bytes: P::SigningKeyBytes::zeroed(),
            matrix: P::Matrix::zeroed(),
            s1: P::SecretL::zeroed(),
            s2: P::SecretK::zeroed(),
            t0: P::VecK::zeroed(),
        }
    }

    /// `ML-DSA.KeyGen_internal` (Algorithm 6): the private key determined by the seed `xi`, and
    /// the encoding of its public key.
    //
    // Keys are tens of kilobytes, too large to move around. The constructors are therefore thin
    // wrappers, inlined into the caller, around a function that fills a key where it lies: the
    // compiler then builds the key directly in the caller's variable.
    #[inline(always)]
    pub fn generate(seed: &[u8; SEED_LEN]) -> (Self, P::VerifyingKeyBytes) {
        let mut pair = (Self::zeroed(), P::VerifyingKeyBytes::zeroed());
        pair.0.fill_from_seed(&mut pair.1, seed, true);
        pair
    }

    /// `ML-DSA.KeyGen_internal` (Algorithm 6) for a key pair that is to be stored, not used: the
    /// encodings of the private and the public key determined by the seed `xi`.
    ///
    /// Faster than [`generate`](Self::generate), which also prepares the private key for signing.
    pub fn generate_encoded(seed: &[u8; SEED_LEN]) -> (P::SigningKeyBytes, P::VerifyingKeyBytes) {
        let mut key = Self::zeroed();
        let mut vk_bytes = P::VerifyingKeyBytes::zeroed();
        key.fill_from_seed(&mut vk_bytes, seed, false);
        (key.bytes, vk_bytes)
    }

    /// Fills in the key of `seed`. With `usable` false only the encoding is complete: `s1` and
    /// `s2` are left empty and `t0` outside the transform domain, and the key must not sign.
    #[inline(never)]
    fn fill_from_seed(&mut self, vk_bytes: &mut P::VerifyingKeyBytes, seed: &[u8; SEED_LEN], usable: bool) {
        let _dit = dit::Guard::new();
        let sk = self;

        let mut expanded = [0u8; 128];
        hash(&[seed, &[P::K as u8, P::L as u8]], &mut expanded);
        let rho: [u8; 32] = expanded[..32].try_into().unwrap();
        let sk_bytes = sk.bytes.as_mut();
        sk_bytes[..32].copy_from_slice(&rho);
        sk_bytes[32..64].copy_from_slice(&expanded[96..]);

        let rho_prime: &[u8; 64] = expanded[32..96].try_into().unwrap();
        let (mut s1, mut s2) = (P::VecL::zeroed(), P::VecK::zeroed());
        sample::expand_s::<P>(s1.as_mut(), rho_prime, 0);
        sample::expand_s::<P>(s2.as_mut(), rho_prime, P::L);
        ct::wipe(&mut expanded);
        let secret = s1.as_ref().iter().chain(s2.as_ref());
        for (poly, out) in secret.zip(sk_bytes[Self::S1_AT..Self::T0_AT].chunks_exact_mut(Self::ETA_LEN)) {
            encode::pack_eta::<P>(out, poly);
        }
        if usable {
            let tables = sk.s1.as_mut().iter_mut().chain(sk.s2.as_mut());
            for (table, poly) in tables.zip(s1.as_ref().iter().chain(s2.as_ref())) {
                table.set::<P>(poly);
            }
        }
        for_each(s1.as_mut(), ntt::forward);

        // The public key is encoded row by row as the matrix is expanded, so that its hash can
        // be computed alongside the rest of the matrix.
        let vk_bytes = vk_bytes.as_mut();
        vk_bytes[..32].copy_from_slice(&rho);
        let (t0, mut rows) = (sk.t0.as_mut(), 0);
        let hashed = sample::Hashed {
            message: vk_bytes,
            digest: &mut sk_bytes[64..Self::S1_AT],
            complete: &mut |matrix, vk_bytes| {
                let complete = matrix.len() / P::L;
                Self::encode_public(&mut vk_bytes[32..], t0, matrix, s1.as_ref(), s2.as_ref(), rows..complete);
                rows = complete;
                32 + rows * packed_len(encode::T1_BITS)
            },
        };
        sample::expand_a::<P>(sk.matrix.as_mut(), &rho, Some(hashed));
        s1.as_mut().zeroize();
        s2.as_mut().zeroize();
        for (poly, out) in sk.t0.as_ref().iter().zip(sk_bytes[Self::T0_AT..].chunks_exact_mut(packed_len(D))) {
            encode::pack_t0(out, poly);
        }
        if usable {
            for_each(sk.t0.as_mut(), ntt::forward);
        }
    }

    /// Computes the given rows of `t = A s1 + s2`, from `s1` in the transform domain and `s2`
    /// outside it, and splits them with `Power2Round`: the high part goes into `t1_bytes`, the
    /// second part of the public key encoding (`pkEncode`, Algorithm 22), and the low part into
    /// `t0`. Only those rows of the matrix are read.
    fn encode_public(
        t1_bytes: &mut [u8],
        t0: &mut [Poly],
        matrix: &[Poly],
        s1: &[Poly],
        s2: &[Poly],
        rows: core::ops::Range<usize>,
    ) {
        let t1_len = packed_len(encode::T1_BITS);
        for row in rows {
            let low = &mut t0[row];
            ntt::dot(low, &matrix[row * P::L..][..P::L], s1);
            ntt::inverse_to_montgomery(low);
            poly::add_assign(low, &s2[row]);
            poly::freeze_all(low);
            let mut t1 = *low;
            poly::power2round(&mut t1, low);
            encode::pack_t1(&mut t1_bytes[row * t1_len..][..t1_len], &t1);
        }
    }

    /// Decodes a private key (`skDecode`, Algorithm 25) and expands it.
    ///
    /// Fails if a coefficient of `s1` or `s2` is outside `[-ETA, ETA]`. The public key hash inside
    /// the encoding is taken as is, as the standard specifies.
    #[inline(always)]
    pub fn from_bytes(bytes: &P::SigningKeyBytes) -> Result<Self, Error> {
        let mut result = Ok(Self::zeroed());
        if let Ok(key) = &mut result {
            key.fill_from_bytes(bytes)?;
        }
        result
    }

    #[inline(never)]
    fn fill_from_bytes(&mut self, bytes: &P::SigningKeyBytes) -> Result<(), Error> {
        let _dit = dit::Guard::new();
        let key = self;
        key.bytes = *bytes;
        let bytes = bytes.as_ref();
        let mut valid = true;
        let mut poly = Poly::ZERO;
        let tables = key.s1.as_mut().iter_mut().chain(key.s2.as_mut());
        for (table, input) in tables.zip(bytes[Self::S1_AT..Self::T0_AT].chunks_exact(Self::ETA_LEN)) {
            valid &= encode::unpack_eta::<P>(&mut poly, input);
            table.set::<P>(&poly);
        }
        poly.zeroize();
        // Whether the key is well formed is not secret.
        ct::declassify(&valid);
        if !valid {
            return Err(Error::MalformedSigningKey);
        }
        for (poly, input) in key.t0.as_mut().iter_mut().zip(bytes[Self::T0_AT..].chunks_exact(packed_len(D))) {
            encode::unpack_t0(poly, input);
        }
        sample::expand_a::<P>(key.matrix.as_mut(), bytes[..32].try_into().unwrap(), None);
        for_each(key.t0.as_mut(), ntt::forward);
        Ok(())
    }

    /// The encoded private key (`skEncode`, Algorithm 24).
    pub fn to_bytes(&self) -> P::SigningKeyBytes {
        self.bytes
    }

    /// `ML-DSA.Sign` (Algorithm 2), hedged with the fresh random bytes `rnd`.
    ///
    /// Fails only if `context` is longer than [`MAX_CONTEXT_LEN`] bytes.
    pub fn sign(&self, message: &[u8], context: &[u8], rnd: &[u8; RND_LEN]) -> Result<P::Signature, Error> {
        let prefix = pure_prefix(context)?;
        Ok(self.sign_parts(&[&prefix, context, message], rnd))
    }

    /// `ML-DSA.Sign` (Algorithm 2), deterministic variant.
    ///
    /// Prefer [`sign`](Self::sign) where random bytes are to be had: a fault injected while the
    /// same message is signed twice deterministically can reveal the key.
    ///
    /// Fails only if `context` is longer than [`MAX_CONTEXT_LEN`] bytes.
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<P::Signature, Error> {
        self.sign(message, context, &[0; RND_LEN])
    }

    /// `ML-DSA.Sign_internal` (Algorithm 7) on the formatted message `M'`. An all-zero `rnd`
    /// gives the deterministic variant.
    ///
    /// This is the interface for testing against the standard; applications use [`sign`](Self::sign).
    pub fn sign_internal(&self, formatted_message: &[u8], rnd: &[u8; RND_LEN]) -> P::Signature {
        self.sign_parts(&[formatted_message], rnd)
    }

    fn sign_parts(&self, message: &[&[u8]], rnd: &[u8; RND_LEN]) -> P::Signature {
        let _dit = dit::Guard::new();
        let bytes = self.bytes.as_ref();
        let mu = message_representative(&bytes[64..Self::S1_AT], message);
        let mut rho_second = [0u8; 64];
        hash(&[&bytes[32..64], rnd, &mu], &mut rho_second);

        let mut scratch = SignScratch::<P>::new();
        scratch.commitment[..HASH_LEN].copy_from_slice(&mu);
        let mut signature = P::Signature::zeroed();
        let mut kappa = 0u16;
        sample::squeeze_mask::<P>(&mut scratch.mask_bytes, &rho_second, kappa, None);
        while !self.sign_attempt(&mut scratch, signature.as_mut(), &rho_second, kappa) {
            kappa = kappa.wrapping_add(P::L as u16);
        }
        ct::wipe(&mut rho_second);
        signature
    }

    /// One iteration of the rejection loop of Algorithm 7, with the mask of counter `kappa`
    /// already squeezed into the scratch memory. Returns whether `signature` was written; if
    /// not, the mask of the next iteration has been squeezed.
    fn sign_attempt(
        &self,
        scratch: &mut SignScratch<P>,
        signature: &mut [u8],
        rho_second: &[u8; 64],
        kappa: u16,
    ) -> bool {
        let SignScratch { y, z, w0, w1, c, offsets, t, mask_bytes, commitment } = scratch;
        let (y, z, w0, w1) = (y.as_mut(), z.as_mut(), w0.as_mut(), w1.as_mut());

        // w = A y, split into high bits w1 and low bits w0.
        sample::unpack_mask::<P>(y, mask_bytes);
        z.copy_from_slice(y);
        for_each(z, ntt::forward);
        matrix_mul::<P>(w1, self.matrix.as_ref(), z);
        let (c_tilde, rest) = signature.split_at_mut(P::C_TILDE_LEN);
        let w1_len = packed_len(encode::w1_bits::<P>());
        let commitment = &mut commitment[..HASH_LEN + P::K * w1_len];
        for ((high, low), packed) in
            w1.iter_mut().zip(w0.iter_mut()).zip(commitment[HASH_LEN..].chunks_exact_mut(w1_len))
        {
            ntt::inverse_to_montgomery(high);
            poly::decompose(high, low, P::GAMMA2);
            encode::pack_w1::<P>(packed, high);
        }
        // The challenge is a chain of hashes, one Keccak permutation after the other. They are
        // done alongside those that squeeze the mask of the next attempt, which is needed more
        // often than not: cheaper, even with that mask wasted once per signature.
        let mut challenge = sample::ChallengeHash::new(commitment, c_tilde);
        sample::squeeze_mask::<P>(mask_bytes, rho_second, kappa.wrapping_add(P::L as u16), Some(&mut challenge));
        challenge.finish::<P>(offsets);
        let offsets = &offsets[..P::TAU];

        // r0 = low bits of w - c s2, rejected as soon as one polynomial is out of range. Which
        // polynomial that is may be revealed: every coefficient of a rejected one is out of range
        // with the same probability whatever the key. This test comes first because it fails
        // more often than the next one, at the same cost.
        for (low, s2) in w0.iter_mut().zip(self.s2.as_ref()) {
            sparse::mul::<P>(t, s2, offsets);
            poly::sub_assign(low, t);
            if rejected(poly::exceeds(low, P::GAMMA2 - P::BETA)) {
                return false;
            }
        }

        // z = y + c s1, with the same early rejection.
        for ((z, y), s1) in z.iter_mut().zip(y.iter()).zip(self.s1.as_ref()) {
            sparse::mul::<P>(z, s1, offsets);
            poly::add_assign(z, y);
            if rejected(poly::exceeds(z, P::GAMMA1 - P::BETA)) {
                return false;
            }
        }

        // The hint lets the verifier recover w1 without t0. Only this product is worth a
        // transform of the challenge: t0 is not small.
        sparse::challenge(c, offsets);
        ntt::forward(c);
        let mut ones = 0;
        for ((low, high), t0) in w0.iter_mut().zip(w1.iter()).zip(self.t0.as_ref()) {
            ntt::dot(t, core::slice::from_ref(c), core::slice::from_ref(t0));
            ntt::inverse_to_montgomery(t);
            poly::reduce(t);
            if rejected(poly::exceeds(t, P::GAMMA2)) {
                return false;
            }
            poly::add_assign(low, t);
            ones += poly::make_hint(low, high, P::GAMMA2);
        }
        if rejected(ones > P::OMEGA) {
            return false;
        }
        // The attempt succeeded, so z and the hint are the signature: public.
        ct::declassify(z);
        ct::declassify(w0);

        let (z_bytes, hint_bytes) = rest.split_at_mut(P::L * packed_len(encode::z_bits::<P>()));
        for (z, out) in z.iter().zip(z_bytes.chunks_exact_mut(packed_len(encode::z_bits::<P>()))) {
            encode::pack_z::<P>(out, z);
        }
        encode::pack_hint::<P>(hint_bytes, w0);
        true
    }

    /// The matching public key, recomputed from the private key.
    pub fn verifying_key(&self) -> VerifyingKey<P> {
        let _dit = dit::Guard::new();
        let bytes = self.bytes.as_ref();
        let (mut s1, mut s2, mut t0) = (P::VecL::zeroed(), P::VecK::zeroed(), P::VecK::zeroed());
        let secret = s1.as_mut().iter_mut().chain(s2.as_mut());
        for (poly, input) in secret.zip(bytes[Self::S1_AT..Self::T0_AT].chunks_exact(Self::ETA_LEN)) {
            encode::unpack_eta::<P>(poly, input);
        }
        for_each(s1.as_mut(), ntt::forward);
        let mut vk_bytes = P::VerifyingKeyBytes::zeroed();
        vk_bytes.as_mut()[..32].copy_from_slice(&bytes[..32]);
        let t1_bytes = &mut vk_bytes.as_mut()[32..];
        Self::encode_public(t1_bytes, t0.as_mut(), self.matrix.as_ref(), s1.as_ref(), s2.as_ref(), 0..P::K);
        s1.as_mut().zeroize();
        s2.as_mut().zeroize();
        t0.as_mut().zeroize();
        let mut vk = VerifyingKey::zeroed();
        vk.fill(&vk_bytes, Some(self.matrix.as_ref()));
        vk
    }
}

/// Working memory of the signing loop, wiped on drop.
struct SignScratch<P: ParameterSet> {
    y: P::VecL,
    z: P::VecL,
    w0: P::VecK,
    w1: P::VecK,
    c: Poly,
    /// Where the challenge is nonzero.
    offsets: sparse::Offsets,
    /// One product with the challenge.
    t: Poly,
    mask_bytes: sample::MaskBytes,
    /// What the challenge is the hash of: `mu`, then the encoding of `w1`.
    commitment: [u8; HASH_LEN + 8 * packed_len(4)],
}

impl<P: ParameterSet> SignScratch<P> {
    fn new() -> Self {
        Self {
            y: P::VecL::zeroed(),
            z: P::VecL::zeroed(),
            w0: P::VecK::zeroed(),
            w1: P::VecK::zeroed(),
            c: Poly::ZERO,
            offsets: [0; 64],
            t: Poly::ZERO,
            mask_bytes: sample::MaskBytes::new(),
            commitment: [0; HASH_LEN + 8 * packed_len(4)],
        }
    }
}

impl<P: ParameterSet> Drop for SignScratch<P> {
    fn drop(&mut self) {
        self.y.as_mut().zeroize();
        self.z.as_mut().zeroize();
        self.w0.as_mut().zeroize();
        self.w1.as_mut().zeroize();
        self.c.zeroize();
        self.offsets.zeroize();
        self.t.zeroize();
        ct::wipe(&mut self.commitment);
    }
}

/// An expanded ML-DSA public key.
#[derive(Clone)]
pub struct VerifyingKey<P: ParameterSet> {
    /// The encoding `rho || t1`.
    bytes: P::VerifyingKeyBytes,
    /// `H(bytes)`.
    tr: [u8; HASH_LEN],
    /// The public matrix `A`.
    matrix: P::Matrix,
    /// `-t1 * 2^D` in the transform domain.
    t1: P::VecK,
}

impl<P: ParameterSet> VerifyingKey<P> {
    fn zeroed() -> Self {
        Self {
            bytes: P::VerifyingKeyBytes::zeroed(),
            tr: [0; HASH_LEN],
            matrix: P::Matrix::zeroed(),
            t1: P::VecK::zeroed(),
        }
    }

    /// Expands the encoded key `bytes` into `self`, taking the matrix from `matrix` if there is one.
    #[inline(never)]
    fn fill(&mut self, bytes: &P::VerifyingKeyBytes, matrix: Option<&[Poly]>) {
        let vk = self;
        vk.bytes = *bytes;
        let bytes = bytes.as_ref();
        for (poly, input) in vk.t1.as_mut().iter_mut().zip(bytes[32..].chunks_exact(packed_len(encode::T1_BITS))) {
            encode::unpack_t1(poly, input);
            poly::neg_shift_left_d(poly);
            ntt::forward(poly);
        }
        match matrix {
            Some(matrix) => {
                vk.matrix.as_mut().copy_from_slice(matrix);
                vk.tr = public_key_hash(bytes);
            }
            // The public key hash is computed alongside the matrix.
            None => {
                let rho = bytes[..32].try_into().unwrap();
                let hashed = sample::Hashed {
                    message: vk.bytes.as_mut(),
                    digest: &mut vk.tr,
                    complete: &mut |_, bytes| bytes.len(),
                };
                sample::expand_a::<P>(vk.matrix.as_mut(), rho, Some(hashed));
            }
        }
    }

    /// Decodes a public key (`pkDecode`, Algorithm 23) and expands it. Every byte string of the
    /// right length is a public key.
    #[inline(always)]
    pub fn from_bytes(bytes: &P::VerifyingKeyBytes) -> Self {
        let mut vk = Self::zeroed();
        vk.fill(bytes, None);
        vk
    }

    /// The encoded public key (`pkEncode`, Algorithm 22).
    pub fn to_bytes(&self) -> P::VerifyingKeyBytes {
        self.bytes
    }

    /// `ML-DSA.Verify` (Algorithm 3).
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &P::Signature) -> Result<(), Error> {
        let prefix = pure_prefix(context).map_err(|_| Error::InvalidSignature)?;
        self.verify_parts(&[&prefix, context, message], signature)
    }

    /// `ML-DSA.Verify_internal` (Algorithm 8) on the formatted message `M'`.
    ///
    /// This is the interface for testing against the standard; applications use
    /// [`verify`](Self::verify).
    pub fn verify_internal(&self, formatted_message: &[u8], signature: &P::Signature) -> Result<(), Error> {
        self.verify_parts(&[formatted_message], signature)
    }

    fn verify_parts(&self, message: &[&[u8]], signature: &P::Signature) -> Result<(), Error> {
        let z_len = packed_len(encode::z_bits::<P>());
        let (c_tilde, rest) = signature.as_ref().split_at(P::C_TILDE_LEN);
        let (z_bytes, hint_bytes) = rest.split_at(P::L * z_len);

        let mut z = P::VecL::zeroed();
        for (poly, input) in z.as_mut().iter_mut().zip(z_bytes.chunks_exact(z_len)) {
            encode::unpack_z::<P>(poly, input);
            if poly::exceeds(poly, P::GAMMA1 - P::BETA) {
                return Err(Error::InvalidSignature);
            }
            ntt::forward(poly);
        }
        if !encode::hint_is_valid::<P>(hint_bytes) {
            return Err(Error::InvalidSignature);
        }
        // The challenge and the message representative are unrelated hashes: one Keccak call
        // serves both.
        let mut challenge = sample::challenge_sponge(c_tilde);
        let mut representative = message_sponge(&self.tr, message);
        representative.permute_with(&mut challenge);
        let mut c = Poly::ZERO;
        sample::sample_in_ball_from::<P>(&mut c, challenge);
        ntt::forward(&mut c);
        let mut mu = [0; HASH_LEN];
        representative.squeeze(&mut mu);

        // w1' = UseHint(h, A z - c t1 2^D), hashed as it is produced.
        let mut xof = Sponge::shake256();
        xof.update(&mu);
        let mut packed = [0u8; packed_len(6)];
        let packed = &mut packed[..packed_len(encode::w1_bits::<P>())];
        let mut w = Poly::ZERO;
        for (i, (row, t1)) in self.matrix.as_ref().chunks_exact(P::L).zip(self.t1.as_ref()).enumerate() {
            // One sum for the whole row: the key stores `t1` negated.
            ntt::dot_plus(&mut w, row, z.as_ref(), &c, t1);
            ntt::inverse_to_montgomery(&mut w);
            poly::use_hint(&mut w, encode::hint_positions::<P>(hint_bytes, i), P::GAMMA2);
            encode::pack_w1::<P>(packed, &w);
            xof.update(packed);
        }
        let mut expected = [0u8; 64];
        let expected = &mut expected[..P::C_TILDE_LEN];
        xof.squeeze(expected);
        if expected == c_tilde {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}
