//! End-to-end signing: every signature must verify under RustCrypto's `ml-dsa`.

use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, Signature as RcSignature, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use solana_mldsa_frost::{KeyShare, Message, MlDsaFrost, ThresholdParams, dealer_keygen};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Error, PartyId, ThresholdScheme, run_local};

mod common;

use common::{sign, subsets, verify_with_ml_dsa_44};

#[test]
fn two_of_two_signs_and_verifies() {
    let mut rng = ChaCha20Rng::seed_from_u64(10);
    let tp = ThresholdParams::preset(Level::MlDsa44, 2, 2).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let msg = Message::new(&b"threshold ml-dsa"[..]);
    let (sig, _) = sign(&tp, &pk, &shares, &[0, 1], &msg, &mut rng);
    verify_with_ml_dsa_44(&pk, &msg, &sig);
    assert_eq!(sig.0.len(), tp.mldsa().sig_len());
    assert!(MlDsaFrost::verify(&pk, &Message::new(&b"another message"[..]), &sig).is_err());
}

#[test]
fn every_signer_subset_works() {
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    for (t, n) in [(2, 3), (3, 3), (2, 4), (3, 4), (3, 5)] {
        let tp = ThresholdParams::preset(Level::MlDsa44, t, n).unwrap();
        let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
        for parties in subsets(n, t) {
            let msg = Message::new(format!("({t},{n}) signers {parties:?}"));
            let (sig, _) = sign(&tp, &pk, &shares, &parties, &msg, &mut rng);
            verify_with_ml_dsa_44(&pk, &msg, &sig);
        }
    }
}

#[test]
fn ml_dsa_65_signs_and_verifies() {
    let mut rng = ChaCha20Rng::seed_from_u64(12);
    let tp = ThresholdParams::preset(Level::MlDsa65, 2, 3).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let (sig, _) = sign(
        &tp,
        &pk,
        &shares,
        &[0, 2],
        &Message::new(&b"level 65"[..]),
        &mut rng,
    );
    let vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_bytes()).unwrap();
    let sig = RcSignature::<MlDsa65>::try_from(sig.0.as_slice()).unwrap();
    assert!(VerifyingKey::<MlDsa65>::decode(&vk).verify_with_context(b"level 65", &[], &sig));
}

#[test]
fn execution_success_rate_is_at_least_one_half() {
    let mut rng = ChaCha20Rng::seed_from_u64(13);
    let tp = ThresholdParams::preset(Level::MlDsa44, 2, 3).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let signers = [(PartyId(0), &shares[0]), (PartyId(1), &shares[1])];
    let runs = 200;
    let ok = (0..runs)
        .filter(|_| {
            run_local::<MlDsaFrost>(&tp, &pk, &signers, &Message::new(&b"rate"[..]), &mut rng)
                .is_ok()
        })
        .count();
    assert!(ok * 2 >= runs * 9 / 10, "success {ok}/{runs}");
}

mod protocol_errors {
    use super::*;
    use solana_mldsa_frost::{Commit, Reveal};
    use solana_tsig_core::Broadcast;

    struct Setup {
        tp: ThresholdParams,
        shares: Vec<KeyShare>,
        rng: ChaCha20Rng,
    }

    fn setup() -> Setup {
        let mut rng = ChaCha20Rng::seed_from_u64(20);
        let tp = ThresholdParams::preset(Level::MlDsa44, 2, 3).unwrap();
        let (_, shares) = dealer_keygen(&tp, &mut rng).unwrap();
        Setup { tp, shares, rng }
    }

    fn round1_for(
        s: &mut Setup,
        ids: &[u16],
    ) -> (
        Vec<(PartyId, solana_mldsa_frost::scheme::State1)>,
        Broadcast<Commit>,
    ) {
        let mut states = Vec::new();
        let mut commits = Broadcast::new();
        for &i in ids {
            let (st, c) = MlDsaFrost::round1(&s.tp, &s.shares[usize::from(i)], &mut s.rng).unwrap();
            states.push((PartyId(i), st));
            commits.insert(PartyId(i), c);
        }
        (states, commits)
    }

    #[test]
    fn missing_commit_is_reported() {
        let mut s = setup();
        let (mut states, mut commits) = round1_for(&mut s, &[0, 1]);
        commits.remove(&PartyId(1));
        let (_, st) = states.remove(0);
        let err = MlDsaFrost::round2(
            st,
            &[PartyId(0), PartyId(1)],
            &Message::new(&b"m"[..]),
            &commits,
        )
        .err()
        .unwrap();
        assert_eq!(err, Error::MissingMessage(PartyId(1)));
    }

    #[test]
    fn outsider_cannot_join_round2() {
        let mut s = setup();
        let (mut states, commits) = round1_for(&mut s, &[0, 1]);
        let (_, st) = states.remove(0);
        let err = MlDsaFrost::round2(
            st,
            &[PartyId(1), PartyId(2)],
            &Message::new(&b"m"[..]),
            &commits,
        )
        .err()
        .unwrap();
        assert!(matches!(err, Error::InvalidSigners(_)));
    }

    #[test]
    fn tampered_reveal_is_caught_in_round3() {
        let mut s = setup();
        let ids = [PartyId(0), PartyId(1)];
        let (states, commits) = round1_for(&mut s, &[0, 1]);
        let mut states2 = Vec::new();
        let mut reveals = Broadcast::new();
        for (id, st) in states {
            let (st2, rv) =
                MlDsaFrost::round2(st, &ids, &Message::new(&b"m"[..]), &commits).unwrap();
            states2.push(st2);
            reveals.insert(id, rv);
        }
        let Reveal(ws) = reveals.get_mut(&PartyId(1)).unwrap();
        ws[0].0[0].0[0] = (ws[0].0[0].0[0] + 1) % solana_mldsa_ring::Q;
        let st = states2.remove(0);
        let err = MlDsaFrost::round3(st, &reveals).err().unwrap();
        assert_eq!(err, Error::CommitmentMismatch(PartyId(1)));
    }

    #[test]
    fn out_of_range_reveal_is_malformed() {
        let mut s = setup();
        let ids = [PartyId(0), PartyId(1)];
        let (states, commits) = round1_for(&mut s, &[0, 1]);
        let mut states2 = Vec::new();
        let mut reveals = Broadcast::new();
        for (id, st) in states {
            let (st2, rv) =
                MlDsaFrost::round2(st, &ids, &Message::new(&b"m"[..]), &commits).unwrap();
            states2.push(st2);
            reveals.insert(id, rv);
        }
        reveals.get_mut(&PartyId(1)).unwrap().0[0].0[0].0[0] = -1;
        let err = MlDsaFrost::round3(states2.remove(0), &reveals)
            .err()
            .unwrap();
        assert_eq!(err, Error::MalformedMessage(PartyId(1)));
    }
}

#[test]
fn success_model_matches_measured_rate() {
    use solana_mldsa_frost::model::{execution_success, global_pass_rate};
    let mut rng = ChaCha20Rng::seed_from_u64(14);
    let tp = ThresholdParams::preset(Level::MlDsa44, 3, 5).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let signers: Vec<(PartyId, &KeyShare)> = (0..3)
        .map(|i| (PartyId(i), &shares[usize::from(i)]))
        .collect();
    let runs = 800;
    let ok = (0..runs)
        .filter(|_| {
            run_local::<MlDsaFrost>(&tp, &pk, &signers, &Message::new(&b"model"[..]), &mut rng)
                .is_ok()
        })
        .count();
    let measured = ok as f64 / runs as f64;
    let predicted = execution_success(&tp, global_pass_rate(&tp, 3000, &mut rng));
    assert!(
        (measured - predicted).abs() < 0.08,
        "measured {measured}, predicted {predicted}"
    );
}

#[test]
fn context_is_bound_into_the_signature_and_matches_ml_dsa() {
    use solana_mldsa_frost::message::MAX_CONTEXT_LEN;

    let mut rng = ChaCha20Rng::seed_from_u64(15);
    let tp = ThresholdParams::preset(Level::MlDsa44, 2, 3).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let vk = EncodedVerifyingKey::<MlDsa44>::try_from(pk.as_bytes()).unwrap();
    let vk = VerifyingKey::<MlDsa44>::decode(&vk);

    let long = vec![0x5a; MAX_CONTEXT_LEN];
    for ctx in [&b""[..], b"tls-cert", b"\x00", &long] {
        let msg = Message::with_context(ctx, &b"payload"[..]).unwrap();
        let (sig, _) = sign(&tp, &pk, &shares, &[0, 2], &msg, &mut rng);
        let rc = RcSignature::<MlDsa44>::try_from(sig.0.as_slice()).unwrap();

        // The unmodified ml-dsa verifier accepts it under exactly this context ...
        assert!(
            vk.verify_with_context(b"payload", ctx, &rc),
            "ctx len {}",
            ctx.len()
        );
        // ... and rejects it under any other context or message.
        assert!(!vk.verify_with_context(b"payload", b"other-ctx", &rc));
        assert!(!vk.verify_with_context(b"other payload", ctx, &rc));
        // Our own verification agrees.
        assert!(MlDsaFrost::verify(&pk, &msg, &sig).is_ok());
        let other = Message::with_context(&b"other-ctx"[..], &b"payload"[..]).unwrap();
        assert!(MlDsaFrost::verify(&pk, &other, &sig).is_err());
    }
}

#[test]
fn oversized_context_is_rejected() {
    use solana_mldsa_frost::message::MAX_CONTEXT_LEN;
    let err = Message::with_context(vec![0u8; MAX_CONTEXT_LEN + 1], &b"m"[..]).unwrap_err();
    assert!(matches!(err, Error::InvalidParameters(_)));
}

/// A threshold signature over `(msg, ctx)` is accepted by ml-dsa's own `verify_mu` with the
/// `mu` ml-dsa would compute, at every security level.
#[test]
fn threshold_signature_verifies_against_ml_dsa_mu_at_every_level() {
    use ml_dsa::MlDsa87;
    fn check<P: ml_dsa::MlDsaParams>(level: Level, t: usize, n: usize, seed: u64) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let tp = ThresholdParams::preset(level, t, n).unwrap();
        let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
        let msg = Message::with_context(&b"ctx"[..], &b"mu check"[..]).unwrap();
        let parties: Vec<u16> = (0..t as u16).collect();
        let (sig, _) = sign(&tp, &pk, &shares, &parties, &msg, &mut rng);

        let vk = EncodedVerifyingKey::<P>::try_from(pk.as_bytes()).unwrap();
        let vk = VerifyingKey::<P>::decode(&vk);
        let sig = RcSignature::<P>::try_from(sig.0.as_slice()).unwrap();
        let tr = solana_mldsa_ring::fips::shake256(&[pk.as_bytes()], 64);
        let mu = solana_mldsa_ring::fips::compute_mu(&tr.try_into().unwrap(), b"ctx", b"mu check");
        assert!(vk.verify_mu(&mu.as_slice().try_into().unwrap(), &sig));
        assert!(vk.verify_with_context(b"mu check", b"ctx", &sig));
    }
    check::<MlDsa44>(Level::MlDsa44, 2, 2, 31);
    check::<MlDsa65>(Level::MlDsa65, 2, 3, 32);
    check::<MlDsa87>(Level::MlDsa87, 2, 3, 33);
}
