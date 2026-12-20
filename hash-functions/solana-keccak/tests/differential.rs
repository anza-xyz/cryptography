//! Every hash function of this crate against the RustCrypto `sha3` and `shake` crates, for every
//! input length up to a little over two blocks of the longest rate and for a few longer ones.

use {
    sha3::digest::Digest,
    shake::digest::{ExtendableOutput, Update, XofReader},
    solana_keccak::{Sponge, SpongeBatch, RATE_SHAKE128, RATE_SHAKE256},
};

/// Output lengths on both sides of a block of either rate, and of several blocks.
const OUTPUT_LENGTHS: [usize; 8] =
    [1, 32, RATE_SHAKE256 - 1, RATE_SHAKE256, RATE_SHAKE128, RATE_SHAKE128 + 1, 500, 1000];

fn message(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect()
}

fn lengths() -> impl Iterator<Item = usize> {
    (0..=2 * RATE_SHAKE128 + 1).chain([1000, 8 * RATE_SHAKE128 - 1, 8 * RATE_SHAKE128, 2000])
}

fn rustcrypto_xof<X: Default + Update + ExtendableOutput>(message: &[u8], out: &mut [u8]) {
    let mut xof = X::default();
    xof.update(message);
    xof.finalize_xof().read(out);
}

#[test]
fn sha3_matches_rustcrypto() {
    for len in lengths() {
        let message = message(len);
        let digest = |bits: usize| {
            let mut out = [0u8; 64];
            let mut sponge = Sponge::sha3(bits);
            sponge.update(&message);
            sponge.finalize_into(&mut out[..bits / 8]);
            out
        };
        assert_eq!(digest(224)[..28], sha3::Sha3_224::digest(&message)[..], "SHA3-224 of {len} bytes");
        assert_eq!(digest(256)[..32], sha3::Sha3_256::digest(&message)[..], "SHA3-256 of {len} bytes");
        assert_eq!(digest(384)[..48], sha3::Sha3_384::digest(&message)[..], "SHA3-384 of {len} bytes");
        assert_eq!(digest(512)[..64], sha3::Sha3_512::digest(&message)[..], "SHA3-512 of {len} bytes");
    }
}

#[test]
fn shake_matches_rustcrypto() {
    for len in lengths() {
        let message = message(len);
        for out_len in OUTPUT_LENGTHS {
            let (mut got, mut want) = (vec![0u8; out_len], vec![0u8; out_len]);
            let mut sponge = Sponge::shake128();
            sponge.update(&message);
            sponge.squeeze(&mut got);
            rustcrypto_xof::<shake::Shake128>(&message, &mut want);
            assert_eq!(got, want, "SHAKE128 of {len} bytes, {out_len} out");
            let mut sponge = Sponge::shake256();
            sponge.update(&message);
            sponge.squeeze(&mut got);
            rustcrypto_xof::<shake::Shake256>(&message, &mut want);
            assert_eq!(got, want, "SHAKE256 of {len} bytes, {out_len} out");
        }
    }
}

/// Batches of every size up to nine, which covers every way the backends split a batch into
/// kernel calls.
#[test]
fn shake_batch_matches_rustcrypto() {
    const BLOCKS: usize = 3;
    for len in lengths() {
        let inputs: [Vec<u8>; 9] = core::array::from_fn(|k| message(len).iter().map(|b| b ^ k as u8).collect());
        let inputs = inputs.each_ref().map(|input| input.as_slice());
        for used in 0..=inputs.len() {
            let mut batch = SpongeBatch::<9>::shake128(&inputs[..used]);
            let mut got = [[0u8; BLOCKS * RATE_SHAKE128]; 9];
            batch.squeeze_blocks(&mut got.each_mut().map(|g| &mut g[..])[..used]);
            for (input, got) in inputs[..used].iter().zip(&got) {
                let mut want = [0u8; BLOCKS * RATE_SHAKE128];
                rustcrypto_xof::<shake::Shake128>(input, &mut want);
                assert_eq!(got, &want, "SHAKE128 of {len} bytes in a batch of {used}");
            }
            let mut batch = SpongeBatch::<9>::shake256(&inputs[..used]);
            let mut got = [[0u8; BLOCKS * RATE_SHAKE256]; 9];
            batch.squeeze_blocks(&mut got.each_mut().map(|g| &mut g[..])[..used]);
            for (input, got) in inputs[..used].iter().zip(&got) {
                let mut want = [0u8; BLOCKS * RATE_SHAKE256];
                rustcrypto_xof::<shake::Shake256>(input, &mut want);
                assert_eq!(got, &want, "SHAKE256 of {len} bytes in a batch of {used}");
            }
        }
    }
}
