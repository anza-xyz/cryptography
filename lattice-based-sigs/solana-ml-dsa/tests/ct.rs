//! Constant-time check of signing with Valgrind's Memcheck ("ctgrind").
//!
//! Run on Linux as
//!
//! ```text
//! cargo test --release --features ct-testing --test ct --no-run
//! valgrind --error-exitcode=1 --track-origins=yes <the test binary>
//! ```
//!
//! The secret parts of the signing key and the signing randomness are marked undefined, so
//! Memcheck reports any branch or memory index that depends on them, except through the values
//! the library declassifies (the outcome of each rejection test, rejected challenges, and the
//! finished signature). Outside Valgrind this is an ordinary sign-and-verify test.

use solana_ml_dsa::{classify, declassify, MlDsa44, MlDsa65, MlDsa87, ParameterSet, SigningKey, VerifyingKey};

/// Offset of the secret seed `K` in an encoded signing key, after the public `rho`.
const K_AT: usize = 32;
/// Offset of `s1`, after the public key hash `tr`.
const S1_AT: usize = 128;

fn sign_with_secret_inputs<P: ParameterSet>() {
    for round in 0..4u8 {
        let (sk, vk_bytes) = SigningKey::<P>::generate(&[round; 32]);
        let sk_bytes = sk.to_bytes();
        let rnd = [round.wrapping_mul(37); 32];
        classify(&sk_bytes.as_ref()[K_AT..K_AT + 32]);
        classify(&sk_bytes.as_ref()[S1_AT..]);
        classify(&rnd);

        let sk = SigningKey::<P>::from_bytes(&sk_bytes).unwrap();
        let message = [round; 40];
        let signature = sk.sign(&message, b"ct", &rnd).unwrap();

        // The signature is public; the key bytes are checked no further.
        declassify(signature.as_ref());
        assert!(VerifyingKey::<P>::from_bytes(&vk_bytes).verify(&message, b"ct", &signature).is_ok());
        declassify(sk_bytes.as_ref());
    }
}

#[test]
fn ml_dsa_44() {
    sign_with_secret_inputs::<MlDsa44>();
}

#[test]
fn ml_dsa_65() {
    sign_with_secret_inputs::<MlDsa65>();
}

#[test]
fn ml_dsa_87() {
    sign_with_secret_inputs::<MlDsa87>();
}
