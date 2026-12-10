//! Polynomials, polynomial vectors and the public matrix `A`.
//!
//! Operations are plain integer operations unless stated otherwise: nothing is
//! reduced mod `q` implicitly. Use [`Poly::reduced`] / [`Poly::centered`] to
//! move between integer vectors (signing randomness, responses) and residues.

use crate::ntt;
use crate::params::N;

/// An element of `Z[X]/(X^256 + 1)` with small `i32` coefficients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poly(pub [i32; N]);

impl Default for Poly {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Poly {
    /// The zero polynomial.
    pub const ZERO: Poly = Poly([0; N]);

    /// Canonical residues in `[0, q)`.
    pub fn reduced(&self) -> Poly {
        Poly(self.0.map(|x| crate::ct::reduce(i64::from(x))))
    }

    /// Centered residues in `(-q/2, q/2]`.
    pub fn centered(&self) -> Poly {
        Poly(self.0.map(center))
    }

    /// Coefficient-wise sum, without reduction.
    pub fn add(&self, o: &Poly) -> Poly {
        Poly(std::array::from_fn(|i| self.0[i] + o.0[i]))
    }

    /// Coefficient-wise difference, without reduction.
    pub fn sub(&self, o: &Poly) -> Poly {
        Poly(std::array::from_fn(|i| self.0[i] - o.0[i]))
    }

    /// Multiply every coefficient by `k`, without reduction.
    pub fn scale(&self, k: i32) -> Poly {
        Poly(self.0.map(|x| x * k))
    }

    /// Largest absolute coefficient, without any reduction.
    pub fn inf_norm(&self) -> i32 {
        self.0.iter().map(|x| x.saturating_abs()).max().unwrap_or(0)
    }

    /// Exact negacyclic product with a ternary polynomial `c` (coefficients in `{-1, 0, 1}`).
    pub fn mul_ternary(&self, c: &Poly) -> Poly {
        let mut out = [0i32; N];
        for (i, &ci) in c.0.iter().enumerate() {
            if ci == 0 {
                continue;
            }
            debug_assert!(ci == 1 || ci == -1, "challenge must be ternary");
            for (j, &sj) in self.0.iter().enumerate() {
                let k = i + j;
                if k < N {
                    out[k] += ci * sj;
                } else {
                    out[k - N] -= ci * sj;
                }
            }
        }
        Poly(out)
    }

    /// Product in `Z_q[X]/(X^256 + 1)`; output is canonical.
    pub fn mul_mod_q(&self, o: &Poly) -> Poly {
        let (mut a, mut b) = (self.reduced().0, o.reduced().0);
        ntt::ntt(&mut a);
        ntt::ntt(&mut b);
        let mut p = ntt::pointwise(&a, &b);
        ntt::inv_ntt(&mut p);
        Poly(p)
    }
}

/// Centered representative of `x mod q` in `(-q/2, q/2]`.
pub fn center(x: i32) -> i32 {
    crate::ct::center(i64::from(x))
}

/// A vector of polynomials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolyVec(pub Vec<Poly>);

impl PolyVec {
    /// A vector of `len` zero polynomials.
    pub fn zero(len: usize) -> Self {
        PolyVec(vec![Poly::ZERO; len])
    }

    /// Number of polynomials.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the vector has no polynomials.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn zip(&self, o: &PolyVec, f: impl Fn(&Poly, &Poly) -> Poly) -> PolyVec {
        assert_eq!(self.len(), o.len(), "vector length mismatch");
        PolyVec(self.0.iter().zip(&o.0).map(|(a, b)| f(a, b)).collect())
    }

    /// Component-wise sum; panics if the lengths differ.
    pub fn add(&self, o: &PolyVec) -> PolyVec {
        self.zip(o, Poly::add)
    }

    /// Component-wise difference; panics if the lengths differ.
    pub fn sub(&self, o: &PolyVec) -> PolyVec {
        self.zip(o, Poly::sub)
    }

    /// Multiply every coefficient by `k`, without reduction.
    pub fn scale(&self, k: i32) -> PolyVec {
        PolyVec(self.0.iter().map(|p| p.scale(k)).collect())
    }

    /// Canonical residues in `[0, q)`.
    pub fn reduced(&self) -> PolyVec {
        PolyVec(self.0.iter().map(Poly::reduced).collect())
    }

    /// Centered residues in `(-q/2, q/2]`.
    pub fn centered(&self) -> PolyVec {
        PolyVec(self.0.iter().map(Poly::centered).collect())
    }

    /// Largest absolute coefficient, without any reduction.
    pub fn inf_norm(&self) -> i32 {
        self.0.iter().map(Poly::inf_norm).max().unwrap_or(0)
    }

    /// Exact product of every component with a ternary polynomial.
    pub fn mul_ternary(&self, c: &Poly) -> PolyVec {
        PolyVec(self.0.iter().map(|p| p.mul_ternary(c)).collect())
    }

    /// Split into the first `at` components and the rest.
    pub fn split(&self, at: usize) -> (PolyVec, PolyVec) {
        (
            PolyVec(self.0[..at].to_vec()),
            PolyVec(self.0[at..].to_vec()),
        )
    }
}

/// The public matrix `A`, stored in the NTT domain (as `ExpandA` returns it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matrix {
    pub(crate) rows: Vec<Vec<[i32; N]>>,
}

impl Matrix {
    /// Wrap rows of NTT-domain polynomials (`k` rows of `l` entries).
    pub fn from_ntt_rows(rows: Vec<Vec<[i32; N]>>) -> Self {
        Matrix { rows }
    }

    /// Number of rows.
    pub fn k(&self) -> usize {
        self.rows.len()
    }

    /// Number of columns.
    pub fn l(&self) -> usize {
        self.rows.first().map_or(0, Vec::len)
    }

    /// `A * v mod q` (canonical output). `v` may hold any integers.
    pub fn mul_vec(&self, v: &PolyVec) -> PolyVec {
        assert_eq!(v.len(), self.l(), "dimension mismatch");
        let v_hat: Vec<[i32; N]> =
            v.0.iter()
                .map(|p| {
                    let mut a = p.reduced().0;
                    ntt::ntt(&mut a);
                    a
                })
                .collect();
        PolyVec(
            self.rows
                .iter()
                .map(|row| {
                    let mut acc = [0i64; N];
                    for (a, b) in row.iter().zip(&v_hat) {
                        for i in 0..N {
                            acc[i] +=
                                i64::from(crate::ct::reduce(i64::from(a[i]) * i64::from(b[i])));
                        }
                    }
                    let mut out = acc.map(crate::ct::reduce);
                    ntt::inv_ntt(&mut out);
                    Poly(out)
                })
                .collect(),
        )
    }

    /// `[A | I] * (y, e) = A*y + e mod q`, the full MLWE sample used as a commitment.
    pub fn mlwe(&self, ye: &PolyVec) -> PolyVec {
        let (y, e) = ye.split(self.l());
        self.mul_vec(&y).add(&e).reduced()
    }
}

impl zeroize::Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl zeroize::Zeroize for PolyVec {
    fn zeroize(&mut self) {
        self.0.iter_mut().for_each(zeroize::Zeroize::zeroize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Q;

    fn pseudo_poly(seed: u32) -> Poly {
        let mut x = seed;
        Poly(std::array::from_fn(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 8) as i32 % Q
        }))
    }

    fn schoolbook(a: &Poly, b: &Poly) -> Poly {
        let q = i64::from(Q);
        let mut out = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = i64::from(a.0[i]) * i64::from(b.0[j]) % q;
                if i + j < N {
                    out[i + j] += p;
                } else {
                    out[i + j - N] -= p;
                }
            }
        }
        Poly(out.map(|x| x.rem_euclid(q) as i32))
    }

    #[test]
    fn ntt_product_matches_schoolbook() {
        for s in 1..4 {
            let (a, b) = (pseudo_poly(s), pseudo_poly(s + 100));
            assert_eq!(a.mul_mod_q(&b), schoolbook(&a.reduced(), &b.reduced()));
        }
    }

    #[test]
    fn ternary_product_matches_mod_q_product() {
        let a = pseudo_poly(7).centered().map_small();
        let mut c = Poly::ZERO;
        for (i, v) in [(0, 1), (5, -1), (200, 1), (255, -1)] {
            c.0[i] = v;
        }
        assert_eq!(a.mul_ternary(&c).reduced(), a.mul_mod_q(&c));
    }

    #[test]
    fn matrix_mlwe_adds_error() {
        let a = crate::sample::expand_a(&[9; 32], 2, 3);
        let ye = PolyVec((0..5).map(|i| pseudo_poly(i + 50).map_small()).collect());
        let (y, e) = ye.split(3);
        assert_eq!(a.mlwe(&ye), a.mul_vec(&y).add(&e).reduced());
    }

    impl Poly {
        /// Shrink coefficients to `[-1000, 1000]` for tests that need exact integer products.
        fn map_small(&self) -> Poly {
            Poly(self.0.map(|x| x % 1000))
        }
    }
}
