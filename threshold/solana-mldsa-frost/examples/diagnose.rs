//! Where does an execution lose its success probability? Local rejection vs. the global check.
//!
//! Usage: `cargo run --release -p solana-mldsa-frost --example diagnose -- <44|65|87> <T> <N> [runs]`

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use solana_mldsa_frost::{KeyShare, Message, MlDsaFrost, ThresholdParams, dealer_keygen};
use solana_mldsa_ring::Level;
use solana_tsig_core::{Broadcast, PartyId, ThresholdScheme};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let level = match a[0].as_str() {
        "44" => Level::MlDsa44,
        "65" => Level::MlDsa65,
        _ => Level::MlDsa87,
    };
    let (t, n): (usize, usize) = (a[1].parse().unwrap(), a[2].parse().unwrap());
    let runs: usize = a.get(3).map_or(300, |s| s.parse().unwrap());

    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let tp = ThresholdParams::preset(level, t, n).unwrap();
    let (pk, shares) = dealer_keygen(&tp, &mut rng).unwrap();
    let ids: Vec<PartyId> = (0..t as u16).map(PartyId).collect();
    let msg = Message::new(&b"diag"[..]);
    let signers: Vec<&KeyShare> = ids.iter().map(|i| &shares[i.index()]).collect();

    let (mut party_reps, mut party_ok) = (0usize, 0usize);
    let (mut session_reps, mut session_ok) = (0usize, 0usize);
    let (mut execs_with_session, mut execs_signed) = (0usize, 0usize);
    for _ in 0..runs {
        let mut st1 = Vec::new();
        let mut commits = Broadcast::new();
        for (id, sh) in ids.iter().zip(&signers) {
            let (s, c) = MlDsaFrost::round1(&tp, sh, &mut rng).unwrap();
            st1.push(s);
            commits.insert(*id, c);
        }
        let mut st2 = Vec::new();
        let mut reveals = Broadcast::new();
        for (id, s) in ids.iter().zip(st1) {
            let (s, r) = MlDsaFrost::round2(s, &ids, &msg, &commits).unwrap();
            st2.push(s);
            reveals.insert(*id, r);
        }
        let mut responses = Broadcast::new();
        for (id, s) in ids.iter().zip(st2) {
            responses.insert(*id, MlDsaFrost::round3(s, &reveals).unwrap());
        }
        let mut any_session = false;
        let sessions: Vec<Vec<bool>> = (0..tp.k_reps)
            .map(|j| ids.iter().map(|i| responses[i].0[j].is_some()).collect())
            .collect();
        for oks in &sessions {
            party_reps += oks.len();
            party_ok += oks.iter().filter(|&&b| b).count();
            session_reps += 1;
            if oks.iter().all(|&b| b) {
                session_ok += 1;
                any_session = true;
            }
        }
        execs_with_session += usize::from(any_session);
        execs_signed +=
            usize::from(MlDsaFrost::combine(&tp, &pk, &ids, &msg, &reveals, &responses).is_ok());
    }
    let m = tp.rejection_constant();
    let f = |x: usize, y: usize| x as f64 / y as f64;
    println!("{level:?} ({t},{n}) K={} over {runs} executions", tp.k_reps);
    println!(
        "  predicted per-party acceptance 1/M       = {:.4}",
        1.0 / m
    );
    println!(
        "  observed  per-party acceptance           = {:.4}",
        f(party_ok, party_reps)
    );
    println!(
        "  predicted per-session (all T accept)     = {:.4}",
        (1.0 / m).powi(t as i32)
    );
    println!(
        "  observed  per-session                    = {:.4}",
        f(session_ok, session_reps)
    );
    println!(
        "  executions with >=1 all-accepted session = {:.3}",
        f(execs_with_session, runs)
    );
    println!(
        "  executions that produced a signature     = {:.3}",
        f(execs_signed, runs)
    );

    let v = solana_mldsa_frost::model::global_pass_rate(&tp, 4000, &mut rng);
    println!(
        "  model: global pass v = {v:.3}, execution success = {:.3}",
        solana_mldsa_frost::model::execution_success(&tp, v)
    );
    println!(
        "  model: K needed for 0.5 = {}, for 0.9 = {}",
        solana_mldsa_frost::model::min_repetitions(&tp, v, 0.5),
        solana_mldsa_frost::model::min_repetitions(&tp, v, 0.9)
    );
}
