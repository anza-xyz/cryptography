//! Short replicated secret sharing: share indexing and balanced share assignment.
//!
//! One short secret `s_I` exists per set `I` of `N - T + 1` parties. A [`ShareId`]
//! is the bitmask of `I`. Any `T` signers jointly own every share, and
//! [`assign`] splits them so no signer carries more than necessary (a smaller
//! partial secret means a smaller hyperball and a higher acceptance rate).

use std::collections::BTreeMap;

use solana_tsig_core::PartyId;

/// Bitmask of the parties that hold a share (`bit i` set means party `i`).
pub type ShareId = u32;

/// All share ids for `(T, N)` in ascending order.
pub fn all_shares(t: usize, n: usize) -> Vec<ShareId> {
    let size = (n - t + 1) as u32;
    (0..1u32 << n).filter(|m| m.count_ones() == size).collect()
}

/// Whether `id` is one of the share sets of `(T, N)`.
pub fn is_share(t: usize, n: usize, id: ShareId) -> bool {
    id >> n == 0 && id.count_ones() as usize == n - t + 1
}

/// The party that leads (and, in the DKG, first samples) a share: its lowest-indexed member.
pub fn leader(share: ShareId) -> PartyId {
    PartyId(share.trailing_zeros() as u16)
}

/// Whether `party` belongs to the share set `share`.
pub fn is_held_by(share: ShareId, party: PartyId) -> bool {
    share >> party.index() & 1 == 1
}

/// Split every share among `signers`, minimizing the largest number of shares per signer.
///
/// Deterministic, so all parties derive the same split from `(T, N, signers)`.
/// `signers` must be sorted and distinct with `signers.len() == t`.
pub fn assign(t: usize, n: usize, signers: &[PartyId]) -> BTreeMap<PartyId, Vec<ShareId>> {
    assert_eq!(signers.len(), t, "need exactly T signers");
    let shares = all_shares(t, n);
    let mut cap = shares.len().div_ceil(t);
    loop {
        if let Some(a) = try_assign(&shares, signers, cap) {
            return signers.iter().copied().zip(a).collect();
        }
        cap += 1;
    }
}

/// Maximum load of an optimal assignment, i.e. the smallest feasible per-signer capacity.
pub fn max_load(t: usize, n: usize) -> usize {
    let signers: Vec<PartyId> = (0..t as u16).map(PartyId).collect();
    assign(t, n, &signers)
        .values()
        .map(Vec::len)
        .max()
        .unwrap_or(0)
}

/// Bipartite b-matching by augmenting paths (Kuhn), with per-signer capacity `cap`.
fn try_assign(shares: &[ShareId], signers: &[PartyId], cap: usize) -> Option<Vec<Vec<ShareId>>> {
    let mut assigned: Vec<Vec<ShareId>> = vec![Vec::new(); signers.len()];
    for &share in shares {
        let mut visited = vec![false; signers.len()];
        if !augment(share, signers, cap, &mut assigned, &mut visited) {
            return None;
        }
    }
    Some(assigned)
}

fn augment(
    share: ShareId,
    signers: &[PartyId],
    cap: usize,
    assigned: &mut Vec<Vec<ShareId>>,
    visited: &mut [bool],
) -> bool {
    for (s, &party) in signers.iter().enumerate() {
        if visited[s] || !is_held_by(share, party) {
            continue;
        }
        visited[s] = true;
        if assigned[s].len() < cap {
            assigned[s].push(share);
            return true;
        }
        for slot in 0..assigned[s].len() {
            let other = assigned[s][slot];
            if augment(other, signers, cap, assigned, visited) {
                assigned[s][slot] = share;
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choose(n: usize, k: usize) -> usize {
        (0..k).fold(1, |acc, i| acc * (n - i) / (i + 1))
    }

    fn subsets(n: usize, k: usize) -> Vec<Vec<PartyId>> {
        (0..1u32 << n)
            .filter(|m| m.count_ones() as usize == k)
            .map(|m| {
                (0..n as u16)
                    .filter(|i| m >> i & 1 == 1)
                    .map(PartyId)
                    .collect()
            })
            .collect()
    }

    #[test]
    fn share_count_matches_binomial() {
        for n in 2..=8 {
            for t in 2..=n {
                assert_eq!(all_shares(t, n).len(), choose(n, n - t + 1));
            }
        }
    }

    /// Every assignment covers each share exactly once, only with a holder, within the paper's bound.
    #[test]
    fn assignment_is_a_balanced_partition() {
        for n in 2..=6 {
            for t in 2..=n {
                let bound = choose(n, t - 1).div_ceil(t);
                for signers in subsets(n, t) {
                    let a = assign(t, n, &signers);
                    let mut seen: Vec<ShareId> = a.values().flatten().copied().collect();
                    seen.sort_unstable();
                    assert_eq!(seen, all_shares(t, n), "(T={t}, N={n}) {signers:?}");
                    for (&party, mine) in &a {
                        assert!(mine.iter().all(|&s| is_held_by(s, party)));
                        assert!(mine.len() <= bound, "load {} > {bound}", mine.len());
                    }
                }
            }
        }
    }

    #[test]
    fn max_load_matches_paper_formula() {
        for n in 2..=6 {
            for t in 2..=n {
                assert_eq!(
                    max_load(t, n),
                    choose(n, t - 1).div_ceil(t),
                    "(T={t}, N={n})"
                );
            }
        }
    }
}
