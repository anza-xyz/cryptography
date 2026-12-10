//! Parameter tables from Appendix A of Celi et al. (ePrint 2026/013, Figs. 9-11).
//!
//! Each row is `(T, N, r, r', K)` with one expansion factor `nu` per level.
//! Values are transcribed unchanged from the paper so results stay comparable with it.
//! The paper targets a per-execution success probability of about 1/2, estimated from a small
//! Monte Carlo sample, so some rows land a little below it (for example level 44 `(4,6)` measures
//! 42 to 48 percent). Use [`crate::model`] to estimate the rate or choose a larger `K`;
//! see `docs/design.md`.

use solana_mldsa_ring::Level;

use crate::params::ThresholdParams;

type Row = (usize, usize, u32, u32, usize);

const ML_DSA_44: &[Row] = &[
    (2, 2, 252778, 252833, 2),
    (2, 3, 310060, 310138, 3),
    (3, 3, 246490, 246546, 4),
    (2, 4, 305919, 305997, 3),
    (3, 4, 279235, 279314, 7),
    (4, 4, 243463, 243519, 8),
    (2, 5, 285363, 285459, 3),
    (3, 5, 282800, 282912, 14),
    (4, 5, 259427, 259526, 30),
    (5, 5, 239924, 239981, 16),
    (2, 6, 300265, 300362, 4),
    (3, 6, 277014, 277139, 19),
    (4, 6, 268705, 268831, 74),
    (5, 6, 250590, 250686, 100),
    (6, 6, 219245, 219301, 37),
];

const ML_DSA_65: &[Row] = &[
    (2, 2, 501495, 501613, 3),
    (2, 3, 540212, 540378, 5),
    (3, 3, 510387, 510504, 9),
    (2, 4, 540212, 540378, 6),
    (3, 4, 506761, 506928, 20),
    (4, 4, 433594, 433711, 26),
    (2, 5, 552371, 552575, 8),
    (3, 5, 552909, 553145, 62),
    (4, 5, 474331, 474535, 205),
    (5, 5, 425914, 426032, 78),
    (2, 6, 571208, 571412, 8),
    (3, 6, 536793, 537058, 95),
    (4, 6, 488704, 488969, 804),
    (5, 6, 461324, 461529, 1200),
    (6, 6, 414896, 415013, 250),
];

const ML_DSA_87: &[Row] = &[
    (2, 2, 503119, 503192, 3),
    (2, 3, 631601, 631703, 4),
    (3, 3, 483107, 483180, 6),
    (2, 4, 632903, 633006, 4),
    (3, 4, 551752, 551854, 11),
    (4, 4, 487958, 488031, 14),
    (2, 5, 607694, 607820, 5),
    (3, 5, 577400, 577546, 26),
    (4, 5, 518384, 518510, 70),
    (5, 5, 468214, 468287, 35),
    (2, 6, 665106, 665232, 5),
    (3, 6, 577541, 577704, 39),
    (4, 6, 517689, 517853, 208),
    (5, 6, 479692, 479819, 295),
    (6, 6, 424124, 424197, 87),
];

fn table(level: Level) -> (&'static [Row], u32) {
    match level {
        Level::MlDsa44 => (ML_DSA_44, 3),
        Level::MlDsa65 => (ML_DSA_65, 6),
        Level::MlDsa87 => (ML_DSA_87, 7),
    }
}

pub(crate) fn lookup(level: Level, t: usize, n: usize) -> Option<ThresholdParams> {
    let (rows, nu) = table(level);
    rows.iter()
        .find(|row| row.0 == t && row.1 == n)
        .map(|&(t, n, r, rp, k)| ThresholdParams {
            level,
            t,
            n,
            k_reps: k,
            nu,
            r: f64::from(r),
            r_prime: f64::from(rp),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_complete_and_valid() {
        for level in [Level::MlDsa44, Level::MlDsa65, Level::MlDsa87] {
            for n in 2..=6 {
                for t in 2..=n {
                    let p = lookup(level, t, n).unwrap_or_else(|| panic!("{level:?} ({t},{n})"));
                    p.validate().unwrap();
                }
            }
        }
        assert!(lookup(Level::MlDsa44, 2, 7).is_none());
    }

    /// Per-party acceptance `1/M` must make a single execution succeed with probability near 1/2
    /// once `K` repetitions are combined (the paper's global check only lowers it further).
    #[test]
    fn k_is_consistent_with_rejection_constant() {
        for level in [Level::MlDsa44, Level::MlDsa65, Level::MlDsa87] {
            for n in 2..=6 {
                for t in 2..=n {
                    let p = lookup(level, t, n).unwrap();
                    let accept = 1.0 / p.rejection_constant();
                    let session = accept.powi(t as i32);
                    let any = 1.0 - (1.0 - session).powi(p.k_reps as i32);
                    assert!(any > 0.5 && any < 1.0, "{level:?} ({t},{n}): {any}");
                }
            }
        }
    }
}
