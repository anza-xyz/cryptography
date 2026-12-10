//! Distributed key generation without a trusted dealer (Appendix D, Fig. 13 of the paper).
//!
//! Every set `S` of `N - T + 1` parties jointly derives one short secret `s_S`:
//! the lowest-indexed member (the *leader*) samples a seed `K_S` and sends it privately to
//! the other members; once the common randomness `R` is fixed by commit-and-reveal, all
//! members derive `s_S = H(S, K_S, R)`. The leader publishes `t_S = [A | I] s_S` (committed first),
//! and the public key is `Power2Round(sum_S t_S)`. Parties sign the full transcript with their
//! long-term keys so that everyone is known to have run the same execution.
//!
//! The protocol is a state machine: [`start`], then [`Dkg1::round2`], [`Dkg2::round3`],
//! [`Dkg3::round4`] and [`Dkg4::finish`], each consuming the previous state. All `N` parties
//! must take part in every round; any inconsistency aborts. The private messages
//! ([`Round1Private`]) must travel over confidential, authenticated channels.

mod messages;
mod rounds;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use rand_core::CryptoRngCore;
use solana_tsig_core::{Broadcast, PartyId, Result};

pub use messages::{Round1Broadcast, Round1Output, Round1Private, Round2Msg, Round3Msg, Round4Msg};
pub use rounds::{Dkg1, Dkg2, Dkg3, Dkg4, start};

use crate::auth::Authenticator;
use crate::keys::{KeyShare, PublicKey};
use crate::params::ThresholdParams;

/// Run the whole DKG in-process (tests, examples). `auths[i]` is party `i`'s authenticator.
pub fn run_local(
    params: &ThresholdParams,
    auths: &[&dyn Authenticator],
    rng: &mut dyn CryptoRngCore,
) -> Result<(PublicKey, Vec<KeyShare>)> {
    let ids: Vec<PartyId> = (0..params.n as u16).map(PartyId).collect();
    let mut states = Vec::new();
    let (mut broadcasts, mut mailbox) = (
        Broadcast::new(),
        BTreeMap::<PartyId, Broadcast<Round1Private>>::new(),
    );
    for &id in &ids {
        let (state, out) = start(params, id, rng)?;
        states.push(state);
        broadcasts.insert(id, out.broadcast);
        for (to, msg) in out.private {
            mailbox.entry(to).or_default().insert(id, msg);
        }
    }
    let empty = Broadcast::new();
    let mut states2 = Vec::new();
    let mut reveals = Broadcast::new();
    for (state, &id) in states.into_iter().zip(&ids) {
        let (state, msg) = state.round2(&broadcasts, mailbox.get(&id).unwrap_or(&empty))?;
        states2.push(state);
        reveals.insert(id, msg);
    }
    let mut commits = Broadcast::new();
    let mut states3 = Vec::new();
    for (s, id) in states2.into_iter().zip(&ids) {
        let (s, m) = s.round3(&reveals)?;
        states3.push(s);
        commits.insert(*id, m);
    }
    let mut msgs4 = Broadcast::new();
    let mut states4 = Vec::new();
    for ((s, id), auth) in states3.into_iter().zip(&ids).zip(auths) {
        let (s, m) = s.round4(&commits, *auth)?;
        states4.push(s);
        msgs4.insert(*id, m);
    }
    let mut outputs = Vec::new();
    for (s, auth) in states4.into_iter().zip(auths) {
        outputs.push(s.finish(&msgs4, *auth)?);
    }
    let pk = outputs[0].0.clone();
    Ok((pk, outputs.into_iter().map(|(_, share)| share).collect()))
}
