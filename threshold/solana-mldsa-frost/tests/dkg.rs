//! Dealer-free key generation: the resulting shares must sign, and misbehaviour must abort.

mod common;

use std::collections::BTreeMap;

use common::{sign, subsets, verify_with_ml_dsa_44};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use solana_mldsa_frost::auth::{Authenticator, MlDsaAuth, generate_identity};
use solana_mldsa_frost::dkg::{self, Round1Private};
use solana_mldsa_frost::{KeyShare, Message, PublicKey, ThresholdParams};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Broadcast, Error, PartyId};

struct Group {
    tp: ThresholdParams,
    auths: Vec<MlDsaAuth>,
    rng: ChaCha20Rng,
}

fn group(t: usize, n: usize, seed: u64) -> Group {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let tp = ThresholdParams::preset(Level::MlDsa44, t, n).unwrap();
    let ids: Vec<_> = (0..n).map(|_| generate_identity(&mut rng)).collect();
    let vks: Vec<Vec<u8>> = ids.iter().map(|(_, vk)| vk.clone()).collect();
    let auths = ids
        .iter()
        .map(|(seed, _)| MlDsaAuth::new(**seed, &vks).unwrap())
        .collect();
    Group { tp, auths, rng }
}

fn keygen(g: &mut Group) -> (PublicKey, Vec<KeyShare>) {
    let refs: Vec<&dyn Authenticator> = g.auths.iter().map(|a| a as &dyn Authenticator).collect();
    dkg::run_local(&g.tp, &refs, &mut g.rng).unwrap()
}

#[test]
fn dkg_shares_sign_and_verify_with_ml_dsa() {
    for (t, n, seed) in [(2, 2, 50), (2, 3, 51), (3, 4, 52), (3, 5, 53)] {
        let mut g = group(t, n, seed);
        let (pk, shares) = keygen(&mut g);
        for parties in subsets(n, t) {
            let msg = Message::new(format!("dkg ({t},{n}) {parties:?}"));
            let (sig, _) = sign(&g.tp, &pk, &shares, &parties, &msg, &mut g.rng);
            verify_with_ml_dsa_44(&pk, &msg, &sig);
        }
    }
}

/// Step-by-step execution so a test can tamper with messages between rounds.
struct Run {
    tp: ThresholdParams,
    ids: Vec<PartyId>,
    states: Vec<dkg::Dkg1>,
    broadcasts: Broadcast<dkg::Round1Broadcast>,
    mailbox: BTreeMap<PartyId, Broadcast<Round1Private>>,
}

fn begin(g: &mut Group) -> Run {
    let ids: Vec<PartyId> = (0..g.tp.n as u16).map(PartyId).collect();
    let (mut states, mut broadcasts, mut mailbox) = (
        Vec::new(),
        Broadcast::new(),
        BTreeMap::<_, Broadcast<_>>::new(),
    );
    for &id in &ids {
        let (s, out) = dkg::start(&g.tp, id, &mut g.rng).unwrap();
        states.push(s);
        broadcasts.insert(id, out.broadcast);
        for (to, m) in out.private {
            mailbox.entry(to).or_default().insert(id, m);
        }
    }
    Run {
        tp: g.tp.clone(),
        ids,
        states,
        broadcasts,
        mailbox,
    }
}

type Round2 = (Vec<dkg::Dkg2>, Broadcast<dkg::Round2Msg>);

fn round2(run: Run) -> Result<Round2, (PartyId, Error)> {
    let empty = Broadcast::new();
    let (mut states, mut reveals) = (Vec::new(), Broadcast::new());
    for (s, id) in run.states.into_iter().zip(&run.ids) {
        let (s, m) = s
            .round2(&run.broadcasts, run.mailbox.get(id).unwrap_or(&empty))
            .map_err(|e| (*id, e))?;
        states.push(s);
        reveals.insert(*id, m);
    }
    let _ = run.tp;
    Ok((states, reveals))
}

#[test]
fn wrong_opening_of_the_common_randomness_is_detected() {
    let mut g = group(2, 3, 60);
    let run = begin(&mut g);
    let (states, mut reveals) = round2(run).unwrap();
    reveals.get_mut(&PartyId(1)).unwrap().r[0] ^= 1;
    let err = states
        .into_iter()
        .next()
        .unwrap()
        .round3(&reveals)
        .err()
        .unwrap();
    assert_eq!(err, Error::CommitmentMismatch(PartyId(1)));
}

#[test]
fn missing_broadcast_is_detected() {
    let mut g = group(2, 3, 61);
    let mut run = begin(&mut g);
    run.broadcasts.remove(&PartyId(2));
    let (_, err) = round2(run).err().unwrap();
    assert_eq!(err, Error::MissingMessage(PartyId(2)));
}

#[test]
fn leader_sending_different_seeds_to_members_is_caught_in_round_4() {
    // (T=2, N=3): sets have size 2; party 0 leads {0,1} and {0,2}. Give party 1 a wrong seed for {0,1}.
    let mut g = group(2, 3, 62);
    let mut run = begin(&mut g);
    let set_01 = 0b011;
    run.mailbox
        .get_mut(&PartyId(1))
        .unwrap()
        .get_mut(&PartyId(0))
        .unwrap()
        .keys
        .get_mut(&set_01)
        .unwrap()[0] ^= 1;
    let (states, reveals) = round2(run).unwrap();

    let mut states3 = Vec::new();
    let mut commits = Broadcast::new();
    for (s, id) in states.into_iter().zip((0..3u16).map(PartyId)) {
        let (s, m) = s.round3(&reveals).unwrap();
        states3.push(s);
        commits.insert(id, m);
    }
    // Party 1 re-derives t_{0,1} from the wrong seed and finds the leader's commitment does not match.
    let auth1 = &g.auths[1];
    let err = states3
        .into_iter()
        .nth(1)
        .unwrap()
        .round4(&commits, auth1)
        .err()
        .unwrap();
    assert_eq!(err, Error::InvalidContribution(PartyId(0)));
}

#[test]
fn signature_by_the_wrong_identity_is_rejected_at_the_end() {
    let mut g = group(2, 3, 63);
    let n = g.tp.n;
    let run = begin(&mut g);
    let (states, reveals) = round2(run).unwrap();
    let mut states3 = Vec::new();
    let mut commits = Broadcast::new();
    for (s, id) in states.into_iter().zip((0..n as u16).map(PartyId)) {
        let (s, m) = s.round3(&reveals).unwrap();
        states3.push(s);
        commits.insert(id, m);
    }
    // Party 2 signs with party 0's identity instead of its own.
    let mut states4 = Vec::new();
    let mut msgs4 = Broadcast::new();
    for (i, s) in states3.into_iter().enumerate() {
        let auth = if i == 2 { &g.auths[0] } else { &g.auths[i] };
        let (s, m) = s.round4(&commits, auth).unwrap();
        states4.push(s);
        msgs4.insert(PartyId(i as u16), m);
    }
    let err = states4
        .into_iter()
        .next()
        .unwrap()
        .finish(&msgs4, &g.auths[0])
        .err()
        .unwrap();
    assert_eq!(err, Error::InvalidTranscriptSignature(PartyId(2)));
}

#[test]
fn tampered_partial_public_key_is_rejected_at_the_end() {
    let mut g = group(2, 3, 64);
    let n = g.tp.n;
    let run = begin(&mut g);
    let (states, reveals) = round2(run).unwrap();
    let mut states3 = Vec::new();
    let mut commits = Broadcast::new();
    for (s, id) in states.into_iter().zip((0..n as u16).map(PartyId)) {
        let (s, m) = s.round3(&reveals).unwrap();
        states3.push(s);
        commits.insert(id, m);
    }
    let mut states4 = Vec::new();
    let mut msgs4 = Broadcast::new();
    for (i, s) in states3.into_iter().enumerate() {
        let (s, m) = s.round4(&commits, &g.auths[i]).unwrap();
        states4.push(s);
        msgs4.insert(PartyId(i as u16), m);
    }
    let t = msgs4
        .get_mut(&PartyId(1))
        .unwrap()
        .reveals
        .values_mut()
        .next()
        .unwrap();
    t.0[0].0[0] = (t.0[0].0[0] + 1) % solana_mldsa_ring::Q;
    let err = states4
        .into_iter()
        .next()
        .unwrap()
        .finish(&msgs4, &g.auths[0])
        .err()
        .unwrap();
    assert_eq!(err, Error::InvalidContribution(PartyId(1)));
}
