//! ML-DSA, the module-lattice-based digital signature algorithm of [FIPS 204].
//!
//! All three parameter sets are provided through the [`ParameterSet`] trait: [`MlDsa44`],
//! [`MlDsa65`] and [`MlDsa87`]. Keys are held in expanded form ([`SigningKey`], [`VerifyingKey`])
//! so that repeated operations with one key do not repeat the key-dependent precomputation.
//!
//! ```
//! use solana_ml_dsa::{MlDsa65, SigningKey, VerifyingKey};
//!
//! let (signing_key, verifying_key) = SigningKey::<MlDsa65>::generate(&[7; 32]);
//! let signature = signing_key.sign(b"message", b"context", &[9; 32]).unwrap();
//! assert!(verifying_key.verify(b"message", b"context", &signature).is_ok());
//!
//! // Keys travel as the byte strings of the standard.
//! let verifying_key = VerifyingKey::<MlDsa65>::from_bytes(&verifying_key.to_bytes());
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
//! attempts, which rejection test failed and on which polynomial, the rejected challenges, and the
//! number of rejected samples while expanding the secret vectors. Verification handles public data only.
//!
//! [FIPS 204]: https://doi.org/10.6028/NIST.FIPS.204

#![no_std]
// Chunk lengths here depend on the parameter set, which `as_chunks` cannot express.
#![allow(clippy::chunks_exact_to_as_chunks)]

#[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
mod aarch64;
mod encode;
mod field;
mod ntt;
mod params;
mod poly;
mod sample;

pub use params::{ByteArray, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use {
    encode::packed_len,
    field::D,
    poly::{Poly, PolyArray},
    solana_keccak::Sponge,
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
    let mut xof = Sponge::shake256();
    xof.update(tr);
    message.iter().for_each(|p| xof.update(p));
    let mut mu = [0; HASH_LEN];
    xof.squeeze(&mut mu);
    mu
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
    /// The secret vectors and the low part of `t`, in the transform domain.
    s1: P::VecL,
    s2: P::VecK,
    t0: P::VecK,
}

impl<P: ParameterSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        self.bytes.as_mut().zeroize();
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
            s1: P::VecL::zeroed(),
            s2: P::VecK::zeroed(),
            t0: P::VecK::zeroed(),
        }
    }

    /// `ML-DSA.KeyGen_internal` (Algorithm 6): the key pair determined by the seed `xi`.
    pub fn generate(seed: &[u8; SEED_LEN]) -> (Self, VerifyingKey<P>) {
        // Both keys are filled in place: they are tens of kilobytes, too large to move around.
        let mut pair = (Self::zeroed(), VerifyingKey::<P>::zeroed());
        let (sk, vk) = (&mut pair.0, &mut pair.1);

        let mut expanded = [0u8; 128];
        hash(&[seed, &[P::K as u8, P::L as u8]], &mut expanded);
        let rho: [u8; 32] = expanded[..32].try_into().unwrap();
        let sk_bytes = sk.bytes.as_mut();
        sk_bytes[..32].copy_from_slice(&rho);
        sk_bytes[32..64].copy_from_slice(&expanded[96..]);

        sample::expand_a::<P>(sk.matrix.as_mut(), &rho);
        vk.matrix.as_mut().copy_from_slice(sk.matrix.as_ref());

        let rho_prime: &[u8; 64] = expanded[32..96].try_into().unwrap();
        sample::expand_s::<P>(sk.s1.as_mut(), rho_prime, 0);
        sample::expand_s::<P>(sk.s2.as_mut(), rho_prime, P::L);
        expanded.zeroize();
        let secret = sk.s1.as_ref().iter().chain(sk.s2.as_ref());
        for (poly, out) in secret.zip(sk_bytes[Self::S1_AT..Self::T0_AT].chunks_exact_mut(Self::ETA_LEN)) {
            encode::pack_eta::<P>(out, poly);
        }
        for_each(sk.s1.as_mut(), ntt::forward);

        // t = A s1 + s2, split into t1 and t0.
        matrix_mul::<P>(vk.t1.as_mut(), sk.matrix.as_ref(), sk.s1.as_ref());
        for ((high, low), s2) in vk.t1.as_mut().iter_mut().zip(sk.t0.as_mut()).zip(sk.s2.as_ref()) {
            ntt::inverse_to_montgomery(high);
            poly::add_assign(high, s2);
            poly::freeze_all(high);
            poly::power2round(high, low);
        }
        vk.finish(&rho);

        sk_bytes[64..Self::S1_AT].copy_from_slice(&vk.tr);
        for (poly, out) in sk.t0.as_ref().iter().zip(sk_bytes[Self::T0_AT..].chunks_exact_mut(packed_len(D))) {
            encode::pack_t0(out, poly);
        }
        for_each(sk.s2.as_mut(), ntt::forward);
        for_each(sk.t0.as_mut(), ntt::forward);
        pair
    }

    /// Decodes a private key (`skDecode`, Algorithm 25) and expands it.
    ///
    /// Fails if a coefficient of `s1` or `s2` is outside `[-ETA, ETA]`. The public key hash inside
    /// the encoding is taken as is, as the standard specifies.
    pub fn from_bytes(bytes: &P::SigningKeyBytes) -> Result<Self, Error> {
        let mut key = Self::zeroed();
        key.bytes = *bytes;
        let bytes = bytes.as_ref();
        let mut valid = true;
        for (poly, input) in key.s1.as_mut().iter_mut().zip(bytes[Self::S1_AT..].chunks_exact(Self::ETA_LEN)) {
            valid &= encode::unpack_eta::<P>(poly, input);
        }
        for (poly, input) in key.s2.as_mut().iter_mut().zip(bytes[Self::S2_AT..].chunks_exact(Self::ETA_LEN)) {
            valid &= encode::unpack_eta::<P>(poly, input);
        }
        if !valid {
            return Err(Error::MalformedSigningKey);
        }
        for (poly, input) in key.t0.as_mut().iter_mut().zip(bytes[Self::T0_AT..].chunks_exact(packed_len(D))) {
            encode::unpack_t0(poly, input);
        }
        sample::expand_a::<P>(key.matrix.as_mut(), bytes[..32].try_into().unwrap());
        for_each(key.s1.as_mut(), ntt::forward);
        for_each(key.s2.as_mut(), ntt::forward);
        for_each(key.t0.as_mut(), ntt::forward);
        Ok(key)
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
        let bytes = self.bytes.as_ref();
        let mu = message_representative(&bytes[64..Self::S1_AT], message);
        let mut rho_second = [0u8; 64];
        hash(&[&bytes[32..64], rnd, &mu], &mut rho_second);

        let mut scratch = SignScratch::<P>::new();
        let mut signature = P::Signature::zeroed();
        let mut kappa = 0u16;
        while !self.sign_attempt(&mut scratch, signature.as_mut(), &mu, &rho_second, kappa) {
            kappa = kappa.wrapping_add(P::L as u16);
        }
        rho_second.zeroize();
        signature
    }

    /// One iteration of the rejection loop of Algorithm 7. Returns whether `signature` was written.
    fn sign_attempt(
        &self,
        scratch: &mut SignScratch<P>,
        signature: &mut [u8],
        mu: &[u8; HASH_LEN],
        rho_second: &[u8; 64],
        kappa: u16,
    ) -> bool {
        let SignScratch { y, z, w0, w1, c } = scratch;
        let (y, z, w0, w1) = (y.as_mut(), z.as_mut(), w0.as_mut(), w1.as_mut());

        // w = A y, split into high bits w1 and low bits w0.
        sample::expand_mask::<P>(y, rho_second, kappa);
        z.copy_from_slice(y);
        for_each(z, ntt::forward);
        matrix_mul::<P>(w1, self.matrix.as_ref(), z);
        let (c_tilde, rest) = signature.split_at_mut(P::C_TILDE_LEN);
        let mut xof = Sponge::shake256();
        xof.update(mu);
        let mut packed = [0u8; packed_len(6)];
        let packed = &mut packed[..packed_len(encode::w1_bits::<P>())];
        for (high, low) in w1.iter_mut().zip(w0.iter_mut()) {
            ntt::inverse_to_montgomery(high);
            poly::freeze_all(high);
            poly::decompose(high, low, P::GAMMA2);
            encode::pack_w1::<P>(packed, high);
            xof.update(packed);
        }
        xof.squeeze(c_tilde);
        sample::sample_in_ball::<P>(c, c_tilde);
        ntt::forward(c);

        // z = y + c s1, rejected as soon as one polynomial is out of range. Which polynomial that
        // is may be revealed: every coefficient of a rejected z is out of range with the same
        // probability whatever the key.
        for ((z, y), s1) in z.iter_mut().zip(y.iter()).zip(self.s1.as_ref()) {
            ntt::dot(z, core::slice::from_ref(c), core::slice::from_ref(s1));
            ntt::inverse_to_montgomery(z);
            poly::add_assign(z, y);
            poly::reduce(z);
            if poly::exceeds(z, P::GAMMA1 - P::BETA) {
                return false;
            }
        }

        // r0 = low bits of w - c s2, with the same early rejection. `y` is free from here on and
        // serves as scratch space.
        let t = &mut y[0];
        for (low, s2) in w0.iter_mut().zip(self.s2.as_ref()) {
            ntt::dot(t, core::slice::from_ref(c), core::slice::from_ref(s2));
            ntt::inverse_to_montgomery(t);
            poly::sub_assign(low, t);
            poly::reduce(low);
            if poly::exceeds(low, P::GAMMA2 - P::BETA) {
                return false;
            }
        }

        // The hint lets the verifier recover w1 without t0.
        let mut ones = 0;
        for ((low, high), t0) in w0.iter_mut().zip(w1.iter()).zip(self.t0.as_ref()) {
            ntt::dot(t, core::slice::from_ref(c), core::slice::from_ref(t0));
            ntt::inverse_to_montgomery(t);
            poly::reduce(t);
            if poly::exceeds(t, P::GAMMA2) {
                return false;
            }
            poly::add_assign(low, t);
            ones += poly::make_hint(low, high, P::GAMMA2);
        }
        if ones > P::OMEGA {
            return false;
        }

        let (z_bytes, hint_bytes) = rest.split_at_mut(P::L * packed_len(encode::z_bits::<P>()));
        for (z, out) in z.iter().zip(z_bytes.chunks_exact_mut(packed_len(encode::z_bits::<P>()))) {
            encode::pack_z::<P>(out, z);
        }
        encode::pack_hint::<P>(hint_bytes, w0);
        true
    }

    /// The matching public key, recomputed from the private key.
    pub fn verifying_key(&self) -> VerifyingKey<P> {
        let bytes = self.bytes.as_ref();
        let mut vk = VerifyingKey::<P>::zeroed();
        vk.matrix.as_mut().copy_from_slice(self.matrix.as_ref());
        matrix_mul::<P>(vk.t1.as_mut(), self.matrix.as_ref(), self.s1.as_ref());
        let mut s2 = Poly::ZERO;
        let mut t0 = Poly::ZERO;
        for (high, input) in vk.t1.as_mut().iter_mut().zip(bytes[Self::S2_AT..].chunks_exact(Self::ETA_LEN)) {
            encode::unpack_eta::<P>(&mut s2, input);
            ntt::inverse_to_montgomery(high);
            poly::add_assign(high, &s2);
            poly::freeze_all(high);
            poly::power2round(high, &mut t0);
        }
        s2.zeroize();
        t0.zeroize();
        vk.finish(bytes[..32].try_into().unwrap());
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
}

impl<P: ParameterSet> SignScratch<P> {
    fn new() -> Self {
        Self { y: P::VecL::zeroed(), z: P::VecL::zeroed(), w0: P::VecK::zeroed(), w1: P::VecK::zeroed(), c: Poly::ZERO }
    }
}

impl<P: ParameterSet> Drop for SignScratch<P> {
    fn drop(&mut self) {
        self.y.as_mut().zeroize();
        self.z.as_mut().zeroize();
        self.w0.as_mut().zeroize();
        self.w1.as_mut().zeroize();
        self.c.zeroize();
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
    /// `t1 * 2^D` in the transform domain.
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

    /// Completes a key whose matrix is set and whose `t1` field holds `t1` itself: encodes it,
    /// hashes the encoding and brings `t1` into its stored form.
    fn finish(&mut self, rho: &[u8; 32]) {
        let bytes = self.bytes.as_mut();
        bytes[..32].copy_from_slice(rho);
        for (poly, out) in self.t1.as_mut().iter_mut().zip(bytes[32..].chunks_exact_mut(packed_len(encode::T1_BITS))) {
            encode::pack_t1(out, poly);
            poly::shift_left_d(poly);
            ntt::forward(poly);
        }
        self.tr = public_key_hash(bytes);
    }

    /// Decodes a public key (`pkDecode`, Algorithm 23) and expands it. Every byte string of the
    /// right length is a public key.
    pub fn from_bytes(bytes: &P::VerifyingKeyBytes) -> Self {
        let mut vk = Self::zeroed();
        vk.bytes = *bytes;
        let bytes = bytes.as_ref();
        for (poly, input) in vk.t1.as_mut().iter_mut().zip(bytes[32..].chunks_exact(packed_len(encode::T1_BITS))) {
            encode::unpack_t1(poly, input);
            poly::shift_left_d(poly);
            ntt::forward(poly);
        }
        sample::expand_a::<P>(vk.matrix.as_mut(), bytes[..32].try_into().unwrap());
        vk.tr = public_key_hash(bytes);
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
        let mut hint = P::VecK::zeroed();
        if !encode::unpack_hint::<P>(hint.as_mut(), hint_bytes) {
            return Err(Error::InvalidSignature);
        }
        let mut c = Poly::ZERO;
        sample::sample_in_ball::<P>(&mut c, c_tilde);
        ntt::forward(&mut c);

        // w1' = UseHint(h, A z - c t1 2^D), hashed as it is produced.
        let mut xof = Sponge::shake256();
        xof.update(&message_representative(&self.tr, message));
        let mut packed = [0u8; packed_len(6)];
        let packed = &mut packed[..packed_len(encode::w1_bits::<P>())];
        let (mut w, mut ct1) = (Poly::ZERO, Poly::ZERO);
        for ((row, t1), hint) in self.matrix.as_ref().chunks_exact(P::L).zip(self.t1.as_ref()).zip(hint.as_ref()) {
            ntt::dot(&mut w, row, z.as_ref());
            ntt::dot(&mut ct1, core::slice::from_ref(&c), core::slice::from_ref(t1));
            poly::sub_assign(&mut w, &ct1);
            poly::reduce(&mut w);
            ntt::inverse_to_montgomery(&mut w);
            poly::freeze_all(&mut w);
            poly::use_hint(&mut w, hint, P::GAMMA2);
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

#[cfg(test)]
mod micro {
    extern crate std;
    use {super::*, std::println, std::time::Instant};

    fn time(name: &str, mut f: impl FnMut()) {
        let mut best = f64::INFINITY;
        for _ in 0..20 {
            let t = Instant::now();
            for _ in 0..200 {
                f();
            }
            best = best.min(t.elapsed().as_nanos() as f64 / 200.0);
        }
        println!("{name:>28}: {best:9.1} ns");
    }

    #[test]
    #[ignore]
    fn micro() {
        type P = MlDsa44;
        let mut m = <P as ParameterSet>::Matrix::zeroed();
        time("expand_a 44 (16 polys)", || sample::expand_a::<P>(m.as_mut(), &[1; 32]));
        let mut y = <P as ParameterSet>::VecL::zeroed();
        time("expand_mask 44 (4 polys)", || sample::expand_mask::<P>(y.as_mut(), &[1; 64], 0));
        time("expand_s 44 (4 polys)", || sample::expand_s::<P>(y.as_mut(), &[1; 64], 0));
        let mut a = m.as_ref()[0];
        poly::reduce(&mut a);
        time("ntt", || ntt::forward(std::hint::black_box(&mut a)));
        poly::reduce(&mut a);
        time("ntt portable plantard", || ntt::portable::forward(std::hint::black_box(&mut a)));
        poly::reduce(&mut a);
        time("ntt portable montgomery", || ntt::portable::forward_montgomery(std::hint::black_box(&mut a)));
        poly::reduce(&mut a);
        #[cfg(all(target_arch = "aarch64", not(feature = "portable")))]
        time("ntt asm montgomery", || aarch64::tests::forward_montgomery(std::hint::black_box(&mut a)));
        poly::reduce(&mut a);
        time("reduce", || poly::reduce(std::hint::black_box(&mut a)));
        time("invntt", || ntt::inverse_to_montgomery(std::hint::black_box(&mut a)));
        let mut o = Poly::ZERO;
        time("dot 1", || ntt::dot(&mut o, &m.as_ref()[..1], &m.as_ref()[4..5]));
        time("dot 4", || ntt::dot(&mut o, &m.as_ref()[..4], &m.as_ref()[4..8]));
        let mut lo = Poly::ZERO;
        time("freeze+decompose", || {
            let mut b = a;
            poly::freeze_all(&mut b);
            poly::decompose(&mut b, &mut lo, P::GAMMA2)
        });
        time("exceeds", || {
            std::hint::black_box(poly::exceeds(std::hint::black_box(&a), 1000));
        });
        let mut buf = [0u8; 576];
        time("pack_z", || encode::pack_z::<P>(&mut buf, std::hint::black_box(&lo)));
        time("unpack_z", || encode::unpack_z::<P>(&mut lo, std::hint::black_box(&buf)));
        time("pack_w1", || encode::pack_w1::<P>(&mut buf[..192], std::hint::black_box(&lo)));
        time("unpack_t1", || encode::unpack_t1(&mut lo, std::hint::black_box(&buf[..320])));
        time("sample_in_ball", || sample::sample_in_ball::<P>(&mut lo, &[3; 32]));
        let mut st = [[7u64; 25]; 2];
        time("keccak permute x1", || solana_keccak::permute(std::hint::black_box(&mut st[0])));
        time("keccak permute x2", || solana_keccak::permute_batch(std::hint::black_box(&mut st)));
        let mut out = [0u8; 64];
        time("shake256 1KB", || hash(&[&[0u8; 1024]], std::hint::black_box(&mut out)));
    }
}
