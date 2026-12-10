//! Storage and wire formats: round trips, strict rejection of malformed input, and parameter checks.

mod common;

use common::{run_rounds, sign, verify_with_ml_dsa_44};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use solana_mldsa_frost::dkg::{Round1Private, Round2Msg, Round3Msg, Round4Msg};
use solana_mldsa_frost::{
    Commit, KeyShare, Message, MlDsaFrost, PublicKey, Response, Reveal, ThresholdParams,
    dealer_keygen,
};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Broadcast, Error, PartyId, ThresholdScheme};

fn setup(
    t: usize,
    n: usize,
    seed: u64,
) -> (ThresholdParams, PublicKey, Vec<KeyShare>, ChaCha20Rng) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let tp = ThresholdParams::preset(Level::MlDsa44, t, n).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    (tp, pk, shares, rng)
}

#[test]
fn public_key_round_trips_and_rejects_bad_lengths() {
    let (_, pk, _, _) = setup(2, 3, 70);
    let parsed = PublicKey::from_bytes(Level::MlDsa44, pk.as_bytes()).unwrap();
    assert_eq!(parsed.as_bytes(), pk.as_bytes());
    assert!(PublicKey::from_bytes(Level::MlDsa44, &pk.as_bytes()[1..]).is_err());
    assert!(PublicKey::from_bytes(Level::MlDsa65, pk.as_bytes()).is_err());
}

#[test]
fn restored_key_shares_still_sign() {
    let (tp, pk, shares, mut rng) = setup(2, 3, 71);
    let restored: Vec<KeyShare> = shares
        .iter()
        .map(|s| KeyShare::from_bytes(&s.to_bytes()).unwrap())
        .collect();
    let msg = Message::new(&b"after restore"[..]);
    let (sig, _) = sign(&tp, &pk, &restored, &[0, 2], &msg, &mut rng);
    verify_with_ml_dsa_44(&pk, &msg, &sig);
}

#[test]
fn key_share_parser_rejects_corruption() {
    let (_, _, shares, _) = setup(2, 3, 72);
    let bytes = shares[1].to_bytes();
    assert!(KeyShare::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert!(KeyShare::from_bytes(&extended).is_err());
    let mut bad_secret = bytes.to_vec();
    *bad_secret.last_mut().unwrap() = 100; // beyond eta
    assert!(KeyShare::from_bytes(&bad_secret).is_err());
    let mut bad_id = bytes.to_vec();
    bad_id[6] = 9; // party id 9 >= n
    assert!(KeyShare::from_bytes(&bad_id).is_err());
    assert!(KeyShare::from_bytes(&[]).is_err());
}

#[test]
fn key_share_for_other_parameters_is_refused() {
    let (_, _, shares, mut rng) = setup(2, 3, 73);
    let other = ThresholdParams::preset(Level::MlDsa44, 3, 4).unwrap();
    let err = MlDsaFrost::round1(&other, &shares[0], &mut rng)
        .err()
        .unwrap();
    assert!(matches!(err, Error::InvalidParameters(_)));
}

#[test]
fn signing_messages_survive_the_wire() {
    let (tp, pk, shares, mut rng) = setup(2, 3, 74);
    let msg = Message::new(&b"over the wire"[..]);
    let ids = [PartyId(0), PartyId(1)];
    for _ in 0..40 {
        let mut states = Vec::new();
        let mut commits = Broadcast::new();
        for &id in &ids {
            let (s, c) = MlDsaFrost::round1(&tp, &shares[id.index()], &mut rng).unwrap();
            states.push((id, s));
            commits.insert(id, Commit::from_bytes(&tp, &c.to_bytes()).unwrap());
        }
        let mut states2 = Vec::new();
        let mut reveals = Broadcast::new();
        for (id, s) in states {
            let (s, r) = MlDsaFrost::round2(s, &ids, &msg, &commits).unwrap();
            states2.push((id, s));
            reveals.insert(id, Reveal::from_bytes(&tp, &r.to_bytes()).unwrap());
        }
        let mut responses = Broadcast::new();
        for (id, s) in states2 {
            let r = MlDsaFrost::round3(s, &reveals).unwrap();
            let bytes = r.to_bytes();
            assert!(bytes.len() <= Response::max_encoded_len(&tp));
            responses.insert(id, Response::from_bytes(&tp, &bytes).unwrap());
        }
        match MlDsaFrost::combine(&tp, &pk, &ids, &msg, &reveals, &responses) {
            Ok(sig) => return verify_with_ml_dsa_44(&pk, &msg, &sig),
            Err(Error::NoValidAttempt) => continue,
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no execution succeeded");
}

#[test]
fn oversized_response_is_rejected_by_the_parser_and_the_combiner() {
    let (tp, pk, shares, mut rng) = setup(2, 2, 75);
    let msg = Message::new(&b"x"[..]);
    let mut t = run_rounds(&tp, &shares, &[0, 1], &msg, &mut rng);

    // Make sure party 0 has a present response to corrupt.
    let victim = t.responses.get_mut(&PartyId(0)).unwrap();
    let slot = victim.0.iter().position(Option::is_some).unwrap_or(0);
    victim.0[slot] = Some(solana_mldsa_ring::PolyVec::zero(tp.mldsa().l));

    t.responses.get_mut(&PartyId(0)).unwrap().0[slot]
        .as_mut()
        .unwrap()
        .0[0]
        .0[0] = i32::MAX;
    let err = MlDsaFrost::combine(&tp, &pk, &t.signers, &msg, &t.reveals, &t.responses)
        .err()
        .unwrap();
    assert_eq!(err, Error::MalformedMessage(PartyId(0)));

    // Large but encodable: the parser applies the same bound.
    t.responses.get_mut(&PartyId(0)).unwrap().0[slot]
        .as_mut()
        .unwrap()
        .0[0]
        .0[0] = 2_000_000;
    assert!(Response::from_bytes(&tp, &t.responses[&PartyId(0)].to_bytes()).is_err());
}

#[test]
fn dkg_messages_round_trip() {
    let tp = ThresholdParams::preset(Level::MlDsa44, 2, 3).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(76);
    let mut mailbox = Vec::new();
    for id in 0..3u16 {
        let (_, out) = solana_mldsa_frost::dkg::start(&tp, PartyId(id), &mut rng).unwrap();
        for msg in out.private.into_values() {
            assert_eq!(
                Round1Private::from_bytes(&tp, &msg.to_bytes()).unwrap(),
                msg
            );
            mailbox.push(msg);
        }
    }
    assert!(!mailbox.is_empty());
    let r2 = Round2Msg { r: [7; 32] };
    assert_eq!(Round2Msg::from_bytes(&r2.to_bytes()).unwrap(), r2);
    let r3 = Round3Msg {
        commits: [(0b011, vec![1; 32]), (0b101, vec![2; 32])].into(),
    };
    assert_eq!(Round3Msg::from_bytes(&tp, &r3.to_bytes()).unwrap(), r3);
    let r4 = Round4Msg {
        reveals: [(0b011, solana_mldsa_ring::PolyVec::zero(4))].into(),
        signature: vec![5; 100],
    };
    assert_eq!(Round4Msg::from_bytes(&tp, &r4.to_bytes()).unwrap(), r4);
    // A share set that does not exist for (T, N) is refused.
    let mut forged = r3.to_bytes();
    forged[2] = 0b111;
    assert!(Round3Msg::from_bytes(&tp, &forged).is_err());
}

#[test]
fn parsers_never_panic_on_garbage() {
    let (tp, _, shares, _) = setup(2, 3, 77);
    let mut rng = ChaCha20Rng::seed_from_u64(78);
    let valid = shares[0].to_bytes();
    for len in [0, 1, 2, 7, 31, 32, 33, 1000, 5000, 100_000] {
        let mut junk = vec![0u8; len];
        rng.fill_bytes(&mut junk);
        let _ = KeyShare::from_bytes(&junk);
        let _ = Reveal::from_bytes(&tp, &junk);
        let _ = Response::from_bytes(&tp, &junk);
        let _ = Commit::from_bytes(&tp, &junk);
        let _ = Round1Private::from_bytes(&tp, &junk);
        let _ = Round2Msg::from_bytes(&junk);
        let _ = Round3Msg::from_bytes(&tp, &junk);
        let _ = Round4Msg::from_bytes(&tp, &junk);
        let _ = PublicKey::from_bytes(Level::MlDsa44, &junk);
    }
    // Every prefix of a valid key share is rejected.
    for cut in (0..valid.len()).step_by(97) {
        assert!(KeyShare::from_bytes(&valid[..cut]).is_err());
    }
}
