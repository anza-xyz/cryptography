use crate::Context;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::Keccak256Hash;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod security;
mod seed_chain;

pub(crate) use seed_chain::{
    SeedChainProof, deserialize_seed_chain_proof, serialize_seed_chain_proof,
};

pub type Val = KoalaBear;
type ByteHash = Keccak256Hash;
type FieldHash = SerializingHasher<ByteHash>;
type MyCompress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
/// Field elements of random salt per Merkle leaf: 5 * 31 bits keeps leaves hiding at 128 bits.
const MERKLE_SALT_ELEMS: usize = 5;
type ValMmcs =
    MerkleTreeHidingMmcs<Val, u8, FieldHash, MyCompress, StdRng, 2, 32, MERKLE_SALT_ELEMS>;
type Challenge = BinomialExtensionField<Val, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
/// Random codewords appended to every committed private matrix. Hiding FRI needs at least
/// one per extension-field coordinate to mask the batched opening.
const NUM_RANDOM_CODEWORDS: usize = 4;
const MIN_VERIFIER_LOG_FINAL_POLY_LEN: usize = 4;
const MIN_VERIFIER_LOG_BLOWUP: usize = 3;
const MIN_VERIFIER_NUM_QUERIES: usize = 2;
const MIN_VERIFIER_COMMIT_POW_BITS: usize = 1;
const MIN_VERIFIER_QUERY_POW_BITS: usize = 1;
const MAX_INNER_PROOF_BYTES: usize = 16 * 1024 * 1024;
/// Most proof-of-work bits the default settings spend at any one grinding site.  Grinding
/// is a search the prover repeats for every proof, so the defaults keep it cheap and reach
/// their security level with queries instead.
const MAX_DEFAULT_GRINDING_BITS: usize = 12;

/// Concrete Plonky3 STARK configuration used by this crate.
pub type SeedChainStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// A serialisable Plonky3 STARK proof under [`SeedChainStarkConfig`].
pub type SeedChainStarkProof = Proof<SeedChainStarkConfig>;

/// FRI and transcript parameters for the STARK prover and verifier.
///
/// Both prover and verifier must use identical settings.
///
/// The defaults reach 100 bits of conjectured security under Plonky3's estimator with 9
/// queries, at the smallest blowup that allows so few: `2^10`, which needs about 6 GB at
/// peak.  A `2^12` blowup saves one more query for four times the memory.  No grinding
/// site asks for more than [`MAX_DEFAULT_GRINDING_BITS`] bits of work.  They are not an
/// audited policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSettings {
    /// Log2 of FRI blowup factor.
    pub log_blowup: usize,
    /// Log2 of FRI final polynomial length.
    pub log_final_poly_len: usize,
    /// Log2 of the largest FRI folding arity.
    pub max_log_arity: usize,
    /// Number of FRI queries.
    pub num_queries: usize,
    /// Commit-phase proof-of-work bits.
    pub commit_proof_of_work_bits: usize,
    /// Query-phase proof-of-work bits.
    pub query_proof_of_work_bits: usize,
    /// Proof-of-work bits ground before the challenge that batches every opened column into
    /// one FRI instance.  That challenge's error grows with the number of opened columns,
    /// which is large for this AIR.
    pub batch_proof_of_work_bits: usize,
    /// Height of the Merkle cap sent in place of each root: `2^h` digests per commitment,
    /// `h` fewer per authentication path.
    pub merkle_cap_height: usize,
    /// Seed for the Fiat-Shamir transcript challenger.
    pub rng_seed: u64,
}

impl Default for ProofSettings {
    fn default() -> Self {
        Self {
            log_blowup: 10,
            log_final_poly_len: 6,
            max_log_arity: 4,
            num_queries: 9,
            commit_proof_of_work_bits: MAX_DEFAULT_GRINDING_BITS,
            query_proof_of_work_bits: MAX_DEFAULT_GRINDING_BITS,
            batch_proof_of_work_bits: MAX_DEFAULT_GRINDING_BITS,
            merkle_cap_height: 0,
            rng_seed: 1,
        }
    }
}

/// Where a [`SeedChainStarkConfig`] draws the randomness that blinds its commitments.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Blinding {
    /// Fresh operating-system entropy.  The prover must use this for every proof: anyone who
    /// can predict the masks and salts can strip them and recover the witness.
    Fresh,
    /// A fixed, public stream.  Use it only where nothing is committed: verifying a proof.
    Public,
}

impl Blinding {
    fn rng(self, stream: u64) -> StdRng {
        match self {
            Self::Fresh => rand::make_rng(),
            Self::Public => StdRng::seed_from_u64(stream),
        }
    }
}

impl ProofSettings {
    /// The settings `gen_pokos` proves with and `verify_pokos` requires.
    ///
    /// Unit tests swap the memory-hungry defaults for a cheap profile so they can run in
    /// parallel; one test still proves and verifies under the real defaults.
    pub(crate) fn active() -> Self {
        #[cfg(not(test))]
        return Self::default();
        #[cfg(test)]
        return Self {
            log_blowup: 3,
            log_final_poly_len: 5,
            max_log_arity: 1,
            num_queries: 8,
            commit_proof_of_work_bits: 1,
            query_proof_of_work_bits: 1,
            batch_proof_of_work_bits: 0,
            merkle_cap_height: 0,
            rng_seed: 1,
        };
    }
}

/// Constructs a [`SeedChainStarkConfig`] from the given `settings`.
///
/// Instantiates the hiding FRI/Merkle parameters, the DFT, and the Fiat-Shamir
/// challenger.  Both prover and verifier must call this with identical
/// `settings` and `context` for the proof to verify; `blinding` only selects where the
/// zero-knowledge masks come from and does not affect verification.
///
/// The transcript starts from `context`, so every challenge depends on it: a proof made
/// for one context does not verify under another.
pub(crate) fn setup_config(
    settings: ProofSettings,
    blinding: Blinding,
    context: &Context,
) -> SeedChainStarkConfig {
    let byte_hash = ByteHash {};
    let field_hash = FieldHash::new(byte_hash);
    let compress = MyCompress::new(byte_hash);
    let val_mmcs = ValMmcs::new(
        field_hash,
        compress,
        settings.merkle_cap_height,
        blinding.rng(0),
    );
    let fri_params = fri_parameters(settings, ChallengeMmcs::new(val_mmcs.clone()));
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        NUM_RANDOM_CODEWORDS,
        blinding.rng(1),
    );
    let mut transcript_seed = settings.rng_seed.to_le_bytes().to_vec();
    transcript_seed.extend_from_slice(context);
    let challenger = Challenger::from_hasher(transcript_seed, byte_hash);
    SeedChainStarkConfig::new(pcs, challenger)
}

fn fri_parameters<M>(settings: ProofSettings, mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: settings.log_blowup,
        log_final_poly_len: settings.log_final_poly_len,
        max_log_arity: settings.max_log_arity,
        num_queries: settings.num_queries,
        batch_proof_of_work_bits: settings.batch_proof_of_work_bits,
        commit_proof_of_work_bits: settings.commit_proof_of_work_bits,
        query_proof_of_work_bits: settings.query_proof_of_work_bits,
        mmcs,
    }
}

/// Returns `true` if `settings` satisfy all minimum security thresholds the
/// verifier enforces.
///
/// The verifier rejects proofs whose settings are weaker than the minimums
/// defined by the `MIN_VERIFIER_*` constants, regardless of whether the proof
/// is otherwise structurally valid.
pub(crate) fn meets_minimum_verifier_policy(settings: ProofSettings) -> bool {
    settings.log_final_poly_len >= MIN_VERIFIER_LOG_FINAL_POLY_LEN
        && settings.log_blowup >= MIN_VERIFIER_LOG_BLOWUP
        && settings.num_queries >= MIN_VERIFIER_NUM_QUERIES
        && settings.commit_proof_of_work_bits >= MIN_VERIFIER_COMMIT_POW_BITS
        && settings.query_proof_of_work_bits >= MIN_VERIFIER_QUERY_POW_BITS
}

/// Validates `settings` for use as prover inputs.
///
/// Returns `Err` if the settings do not meet the minimum verifier policy,
/// preventing the prover from producing a proof that the verifier would
/// immediately reject.
pub(crate) fn validate_settings_for_proving(settings: ProofSettings) -> Result<(), String> {
    if !meets_minimum_verifier_policy(settings) {
        return Err("proof settings do not meet minimum verifier policy".to_string());
    }
    Ok(())
}
