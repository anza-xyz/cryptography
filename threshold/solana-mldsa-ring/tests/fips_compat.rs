//! Differential tests against RustCrypto's `ml-dsa`.

use ml_dsa::{KeyInit, Keypair, MlDsa44, MlDsa65, MlDsa87, SigningKey};
use solana_mldsa_ring::encode::encode_vk;
use solana_mldsa_ring::fips::keygen_internal;
use solana_mldsa_ring::{Level, MlDsaParams};

fn check<P: ml_dsa::MlDsaParams>(level: Level) {
    let params = MlDsaParams::new(level);
    for seed_byte in 0..4u8 {
        let xi = [seed_byte.wrapping_mul(37).wrapping_add(1); 32];
        let km = keygen_internal(&xi, &params);
        let ours = encode_vk(&km.rho, &km.t1);
        let theirs = SigningKey::<P>::new(&xi.into()).verifying_key().encode();
        assert_eq!(
            ours.as_slice(),
            theirs.as_slice(),
            "{level:?} seed {seed_byte}"
        );
        assert_eq!(ours.len(), params.vk_len());
    }
}

#[test]
fn keygen_matches_ml_dsa() {
    check::<MlDsa44>(Level::MlDsa44);
    check::<MlDsa65>(Level::MlDsa65);
    check::<MlDsa87>(Level::MlDsa87);
}

/// `mu` must equal the one `ml-dsa` signs: a signature produced by `ml-dsa` over `(msg, ctx)`
/// verifies against our `mu` through `verify_mu`, and not against `mu` for another context.
fn check_mu<P: ml_dsa::MlDsaParams>(level: Level) {
    let params = MlDsaParams::new(level);
    let long_ctx = vec![0xa5u8; 255];
    for ctx in [&b""[..], b"ctx", b"\x00", &long_ctx] {
        for msg in [&b""[..], b"hello", &[7u8; 1000]] {
            let xi = [9u8; 32];
            let km = keygen_internal(&xi, &params);
            let tr = solana_mldsa_ring::fips::compute_tr(&km.rho, &km.t1);
            let sk = SigningKey::<P>::new(&xi.into());
            let sig = sk.expanded_key().sign_deterministic(msg, ctx).unwrap();
            let vk = sk.verifying_key();
            assert_eq!(
                tr.as_slice(),
                solana_mldsa_ring::fips::shake256(&[vk.encode().as_slice()], 64)
            );

            let accepts = |ctx: &[u8]| {
                let mu = solana_mldsa_ring::fips::compute_mu(&tr, ctx, msg);
                vk.verify_mu(&mu.as_slice().try_into().unwrap(), &sig)
            };
            assert!(accepts(ctx), "{level:?} ctx len {}", ctx.len());
            assert!(!accepts(b"other"));
        }
    }
}

#[test]
fn mu_matches_ml_dsa() {
    check_mu::<MlDsa44>(Level::MlDsa44);
    check_mu::<MlDsa65>(Level::MlDsa65);
    check_mu::<MlDsa87>(Level::MlDsa87);
}

#[test]
fn decode_vk_inverts_encode_vk() {
    use solana_mldsa_ring::encode::{decode_vk, encode_vk};
    for level in [Level::MlDsa44, Level::MlDsa65, Level::MlDsa87] {
        let params = MlDsaParams::new(level);
        let km = keygen_internal(&[9u8; 32], &params);
        let bytes = encode_vk(&km.rho, &km.t1);
        let (rho, t1) = decode_vk(&bytes, &params).expect("well-formed key");
        assert_eq!((rho, t1), (km.rho, km.t1));
        assert!(decode_vk(&bytes[1..], &params).is_none());
    }
}
