//! Public key, key shares, their storage format and trusted-dealer key generation.

use std::collections::BTreeMap;

use rand_core::CryptoRngCore;
use solana_mldsa_ring::encode::{decode_vk, encode_vk};
use solana_mldsa_ring::fips::{compute_tr, split_power2round};
use solana_mldsa_ring::sample::{expand_a, rej_bounded_poly};
use solana_mldsa_ring::{Level, Matrix, MlDsaParams, N, Poly, PolyVec};
use solana_tsig_core::{Error, PartyId, Result};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{Reader, level_byte, level_from_byte};
use crate::params::{ThresholdParams, check_threshold};
use crate::rss::{self, ShareId};

/// A FIPS 204 verifying key together with values derived from it.
#[derive(Clone, Debug)]
pub struct PublicKey {
    level: Level,
    t1: PolyVec,
    bytes: Vec<u8>,
    tr: [u8; 64],
    a: Matrix,
}

impl PublicKey {
    /// Build from the parts of a verifying key; `t1` must hold `k` polynomials with coefficients below `2^10`.
    pub(crate) fn new(level: Level, rho: [u8; 32], t1: PolyVec) -> Self {
        let mldsa = MlDsaParams::new(level);
        Self {
            level,
            bytes: encode_vk(&rho, &t1),
            tr: compute_tr(&rho, &t1),
            a: expand_a(&rho, mldsa.k, mldsa.l),
            t1,
        }
    }

    /// Parse a FIPS 204 `pkEncode` verifying key of the given security level.
    pub fn from_bytes(level: Level, bytes: &[u8]) -> Result<Self> {
        let (rho, t1) = decode_vk(bytes, &MlDsaParams::new(level))
            .ok_or(Error::MalformedEncoding("wrong verifying key length"))?;
        Ok(Self::new(level, rho, t1))
    }

    /// The ML-DSA parameter set this key belongs to.
    pub fn level(&self) -> Level {
        self.level
    }

    /// FIPS 204 `pkEncode` bytes, loadable by any ML-DSA implementation.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn t1(&self) -> &PolyVec {
        &self.t1
    }

    pub(crate) fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    pub(crate) fn matrix(&self) -> &Matrix {
        &self.a
    }
}

/// The short secrets `s_I = (s1_I, s2_I)` a party holds, wiped on drop.
#[derive(Clone)]
pub(crate) struct SecretShares(pub(crate) BTreeMap<ShareId, PolyVec>);

impl Drop for SecretShares {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

/// One party's secret key material: the short secrets of every share set the party belongs to.
///
/// Treat it like a private key. [`KeyShare::to_bytes`] output must be stored encrypted.
#[derive(Clone)]
pub struct KeyShare {
    id: PartyId,
    t: usize,
    n: usize,
    pk: PublicKey,
    secrets: SecretShares,
}

/// Version byte of the [`KeyShare`] storage format.
const KEY_SHARE_FORMAT: u8 = 1;

impl KeyShare {
    pub(crate) fn new(
        params: &ThresholdParams,
        id: PartyId,
        pk: PublicKey,
        secrets: BTreeMap<ShareId, PolyVec>,
    ) -> Self {
        Self {
            id,
            t: params.t,
            n: params.n,
            pk,
            secrets: SecretShares(secrets),
        }
    }

    /// This party's index.
    pub fn id(&self) -> PartyId {
        self.id
    }

    /// The group's verifying key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Whether this share was generated for `(T, N)` and the security level of `params`.
    pub(crate) fn matches(&self, params: &ThresholdParams) -> bool {
        (self.t, self.n, self.pk.level()) == (params.t, params.n, params.level)
    }

    pub(crate) fn secrets(&self) -> &BTreeMap<ShareId, PolyVec> {
        &self.secrets.0
    }

    /// Serialize for storage. The output contains secret key material and is wiped on drop.
    ///
    /// Layout: format byte, level byte, `T`, `N` and party id (`u16` each), the FIPS 204 public key,
    /// the number of secrets (`u32`), then per share set its id (`u32`) and the `l + k` polynomials of
    /// the short secret as one signed byte per coefficient.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![KEY_SHARE_FORMAT, level_byte(self.pk.level())]);
        for value in [self.t, self.n, self.id.index()] {
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        out.extend_from_slice(self.pk.as_bytes());
        out.extend_from_slice(&(self.secrets.0.len() as u32).to_le_bytes());
        for (share, secret) in &self.secrets.0 {
            out.extend_from_slice(&share.to_le_bytes());
            out.extend(
                secret
                    .0
                    .iter()
                    .flat_map(|poly| poly.0.iter().map(|&c| c as i8 as u8)),
            );
        }
        out
    }

    /// Parse the output of [`KeyShare::to_bytes`], checking every field.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8()? != KEY_SHARE_FORMAT {
            return Err(Error::MalformedEncoding("unknown key share format"));
        }
        let level = level_from_byte(reader.u8()?)?;
        let t = usize::from(reader.u16()?);
        let n = usize::from(reader.u16()?);
        let id = usize::from(reader.u16()?);
        check_threshold(t, n)?;
        if id >= n {
            return Err(Error::MalformedEncoding("party id out of range"));
        }
        let mldsa = MlDsaParams::new(level);
        let pk = PublicKey::from_bytes(level, reader.take(mldsa.vk_len())?)?;
        let party = PartyId(id as u16);

        // The party must hold exactly the secrets of the share sets it belongs to, in order.
        let held: Vec<ShareId> = rss::all_shares(t, n)
            .into_iter()
            .filter(|&share| rss::is_held_by(share, party))
            .collect();
        if reader.u32()? as usize != held.len() {
            return Err(Error::MalformedEncoding("wrong number of secrets"));
        }
        let mut secrets = BTreeMap::new();
        for &share in &held {
            if reader.u32()? != share {
                return Err(Error::MalformedEncoding("unexpected share set"));
            }
            secrets.insert(share, read_short_secret(&mut reader, &mldsa)?);
        }
        reader.finish()?;
        Ok(Self {
            id: party,
            t,
            n,
            pk,
            secrets: SecretShares(secrets),
        })
    }
}

/// Read one short secret `(s1, s2)`: `l + k` polynomials, one signed byte per coefficient in `[-eta, eta]`.
fn read_short_secret(reader: &mut Reader, mldsa: &MlDsaParams) -> Result<PolyVec> {
    let bytes = reader.take((mldsa.l + mldsa.k) * N)?;
    let polys = bytes
        .as_chunks::<N>()
        .0
        .iter()
        .map(|chunk| {
            let mut coeffs = [0i32; N];
            for (coeff, &byte) in coeffs.iter_mut().zip(chunk) {
                *coeff = i32::from(byte as i8);
            }
            Poly(coeffs)
        })
        .collect();
    let secret = PolyVec(polys);
    if secret.inf_norm() > mldsa.eta {
        return Err(Error::MalformedEncoding("secret coefficient out of range"));
    }
    Ok(secret)
}

impl std::fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KeyShare({:?}, {} secrets, <redacted>)",
            self.id,
            self.secrets.0.len()
        )
    }
}

/// Expand a 64-byte seed into one short secret `(s1_I, s2_I)` with coefficients uniform in `[-eta, eta]`.
pub(crate) fn short_secret_from_seed(seed: &[u8; 64], mldsa: &MlDsaParams) -> PolyVec {
    PolyVec(
        (0..mldsa.l + mldsa.k)
            .map(|i| {
                let mut s = Zeroizing::new(seed.to_vec());
                s.extend_from_slice(&(i as u16).to_le_bytes());
                rej_bounded_poly(&s, mldsa.eta)
            })
            .collect(),
    )
}

fn sample_short_secret(rng: &mut dyn rand_core::RngCore, mldsa: &MlDsaParams) -> PolyVec {
    let mut seed = [0u8; 64];
    rng.fill_bytes(&mut seed);
    let secret = short_secret_from_seed(&seed, mldsa);
    seed.zeroize();
    secret
}

/// Trusted-dealer key generation (Fig. 5 of the paper).
///
/// Draws one short secret per share set, publishes `t = A*s1 + s2` rounded as in ML-DSA,
/// and hands each party the secrets of the sets it belongs to.
pub fn dealer_keygen(
    params: &ThresholdParams,
    rng: &mut dyn CryptoRngCore,
) -> Result<(PublicKey, Vec<KeyShare>)> {
    params.validate()?;
    let mldsa = params.mldsa();
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho);
    let a = expand_a(&rho, mldsa.k, mldsa.l);

    let shares: Vec<(ShareId, PolyVec)> = rss::all_shares(params.t, params.n)
        .into_iter()
        .map(|id| (id, sample_short_secret(rng, &mldsa)))
        .collect();

    let mut total = PolyVec(vec![Poly::ZERO; mldsa.l + mldsa.k]);
    for (_, s) in &shares {
        total = total.add(s);
    }
    let (mut s1, mut s2) = total.split(mldsa.l);
    let t = a.mul_vec(&s1).add(&s2).reduced();
    let (t1, _t0) = split_power2round(&t);
    for secret in [&mut total, &mut s1, &mut s2] {
        secret.zeroize();
    }
    let pk = PublicKey::new(params.level, rho, t1);

    let key_shares = (0..params.n as u16)
        .map(PartyId)
        .map(|id| {
            let mine = shares
                .iter()
                .filter(|(sid, _)| rss::is_held_by(*sid, id))
                .cloned()
                .collect();
            KeyShare::new(params, id, pk.clone(), mine)
        })
        .collect();
    Ok((pk, key_shares))
}
