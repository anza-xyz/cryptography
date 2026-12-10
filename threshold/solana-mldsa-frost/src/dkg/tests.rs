//! Unit tests of the DKG outputs.

use std::collections::BTreeMap;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use solana_mldsa_ring::fips::split_power2round;
use solana_mldsa_ring::{Level, PolyVec};

use super::run_local;
use crate::auth::{Authenticator, MlDsaAuth, generate_identity};
use crate::params::ThresholdParams;
use crate::rss::{self, ShareId};

/// Every member of a set derives the same short secret, and the public key is the rounded sum of the partial keys.
#[test]
fn shares_are_consistent_and_sum_to_the_public_key() {
    let mut rng = ChaCha20Rng::seed_from_u64(40);
    let params = ThresholdParams::preset(Level::MlDsa44, 3, 5).unwrap();
    let ids: Vec<_> = (0..params.n).map(|_| generate_identity(&mut rng)).collect();
    let vks: Vec<Vec<u8>> = ids.iter().map(|(_, vk)| vk.clone()).collect();
    let auths: Vec<MlDsaAuth> = ids
        .iter()
        .map(|(seed, _)| MlDsaAuth::new(**seed, &vks).unwrap())
        .collect();
    let refs: Vec<&dyn Authenticator> = auths.iter().map(|a| a as &dyn Authenticator).collect();
    let (pk, shares) = run_local(&params, &refs, &mut rng).unwrap();

    let mut by_set: BTreeMap<ShareId, PolyVec> = BTreeMap::new();
    for share in &shares {
        assert_eq!(share.public_key().as_bytes(), pk.as_bytes());
        let mine = share.secrets();
        assert_eq!(
            mine.len(),
            rss::all_shares(params.t, params.n)
                .iter()
                .filter(|&&s| rss::is_held_by(s, share.id()))
                .count()
        );
        for (&set, secret) in mine {
            assert!(rss::is_held_by(set, share.id()));
            assert_eq!(
                by_set.entry(set).or_insert_with(|| secret.clone()),
                secret,
                "members disagree on set {set:b}"
            );
        }
    }
    assert_eq!(by_set.len(), rss::all_shares(params.t, params.n).len());

    let mldsa = params.mldsa();
    let total = by_set
        .values()
        .fold(PolyVec::zero(mldsa.l + mldsa.k), |acc, s| acc.add(s));
    let (s1, s2) = total.split(mldsa.l);
    let t = pk.matrix().mul_vec(&s1).add(&s2).reduced();
    assert_eq!(split_power2round(&t).0, *pk.t1());
}
