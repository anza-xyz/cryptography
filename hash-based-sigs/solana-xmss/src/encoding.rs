//! Incomparable encodings of message hashes.
//!
//! A one-time signature reveals one value from each of its `V` hash chains.
//! The codeword of a message says how far along each chain the revealed value
//! is. Anyone can move a revealed value further along its chain, so a scheme
//! is only secure if no codeword is at least as large as another in every
//! position. An [`Encoding`] turns a message hash into such a codeword.

/// An incomparable encoding with codewords of `V` digits.
pub trait Encoding<const V: usize> {
    /// Length of each hash chain, a power of two between 2 and 256. Digits
    /// are less than this.
    const CHAIN_LEN: usize;

    /// Number of leading digits of a codeword that come from the message hash.
    const MESSAGE_DIGITS: usize;

    /// Number of signing randomness values to try before signing fails.
    const MAX_ATTEMPTS: u32;

    /// Completes a codeword whose leading [`Self::MESSAGE_DIGITS`] digits are
    /// set. Returns `false` if the digits do not extend to a codeword, in
    /// which case the signer hashes the message again with new randomness.
    fn encode(codeword: &mut [u8; V]) -> bool;
}

/// The classic Winternitz encoding with chains of length `W`.
///
/// The message digits are followed by the digits of a checksum, least
/// significant first. Every message hash encodes to a codeword.
pub struct Checksum<const W: usize>;

impl<const V: usize, const W: usize> Encoding<V> for Checksum<W> {
    const CHAIN_LEN: usize = W;
    const MESSAGE_DIGITS: usize = message_digits(V, W);
    const MAX_ATTEMPTS: u32 = 1;

    fn encode(codeword: &mut [u8; V]) -> bool {
        let (message, checksum) = codeword.split_at_mut(<Self as Encoding<V>>::MESSAGE_DIGITS);
        let mut sum = message
            .iter()
            .map(|&digit| W - 1 - usize::from(digit))
            .sum::<usize>();
        for digit in checksum {
            *digit = (sum % W) as u8;
            sum /= W;
        }
        true
    }
}

/// Number of base-`chain_len` digits of the largest checksum.
const fn checksum_digits(message_digits: usize, chain_len: usize) -> usize {
    let mut checksum = message_digits * (chain_len - 1);
    let mut digits = 0;
    while checksum > 0 {
        checksum /= chain_len;
        digits += 1;
    }
    digits
}

const fn message_digits(chains: usize, chain_len: usize) -> usize {
    let mut digits = 1;
    while digits < chains {
        if digits + checksum_digits(digits, chain_len) == chains {
            return digits;
        }
        digits += 1;
    }
    panic!("no Winternitz message length gives this number of chains")
}

/// The target sum Winternitz encoding with chains of length `W`.
///
/// A message hash is a codeword if its digits sum to `T`, so there is no
/// checksum and the signer retries until the sum matches. Verification walks
/// `V * (W - 1) - T` chain steps for every signature. Raising `T` above the
/// expected sum `V * (W - 1) / 2` moves work from the verifier to the signer.
pub struct TargetSum<const W: usize, const T: usize>;

impl<const V: usize, const W: usize, const T: usize> Encoding<V> for TargetSum<W, T> {
    const CHAIN_LEN: usize = W;
    const MESSAGE_DIGITS: usize = {
        assert!(T <= V * (W - 1));
        V
    };
    const MAX_ATTEMPTS: u32 = 1 << 20;

    fn encode(codeword: &mut [u8; V]) -> bool {
        codeword
            .iter()
            .map(|&digit| usize::from(digit))
            .sum::<usize>()
            == T
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn checksum_chain_counts_match_xmss() {
        // RFC 8391 and NIST SP 800-208 parameter sets with w = 16.
        assert_eq!(<Checksum<16> as Encoding<51>>::MESSAGE_DIGITS, 48);
        assert_eq!(<Checksum<16> as Encoding<67>>::MESSAGE_DIGITS, 64);
        assert_eq!(<Checksum<16> as Encoding<131>>::MESSAGE_DIGITS, 128);
    }

    #[test]
    fn checksum_digits_are_little_endian() {
        let mut codeword = [0; 67];
        codeword[..64].fill(15);
        codeword[0] = 0;
        codeword[1] = 14;
        assert!(Checksum::<16>::encode(&mut codeword));
        assert_eq!(codeword[64..], [0, 1, 0]);

        let mut codeword = [0; 67];
        assert!(Checksum::<16>::encode(&mut codeword));
        // 64 * 15 = 0x3c0
        assert_eq!(codeword[64..], [0x0, 0xc, 0x3]);
    }

    #[test]
    fn target_sum_accepts_only_the_target() {
        let mut codeword = [20u8; 39];
        codeword[0] = 21;
        assert!(<TargetSum<32, 781> as Encoding<39>>::encode(&mut codeword));
        codeword[0] = 22;
        assert!(!<TargetSum<32, 781> as Encoding<39>>::encode(&mut codeword));
    }

    proptest! {
        #[test]
        fn checksum_codewords_are_incomparable(
            a in prop::array::uniform32(0u8..16),
            b in prop::array::uniform32(0u8..16),
        ) {
            prop_assume!(a != b);
            let mut x = [0; 35];
            let mut y = [0; 35];
            x[..32].copy_from_slice(&a);
            y[..32].copy_from_slice(&b);
            prop_assert!(Checksum::<16>::encode(&mut x));
            prop_assert!(Checksum::<16>::encode(&mut y));
            prop_assert!(x.iter().zip(&y).any(|(x, y)| x < y));
            prop_assert!(x.iter().zip(&y).any(|(x, y)| x > y));
        }
    }
}
