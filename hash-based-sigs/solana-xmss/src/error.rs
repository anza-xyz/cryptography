use core::fmt;

/// An error from signing or verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Signature verification failed.
    InvalidSignature,
    /// A slice of the wrong length was supplied.
    InvalidLength,
    /// The slot or index is outside the layout of the key.
    InvalidIndex,
    /// The layout is empty or does not fit in a tree with 32-bit leaf indices.
    InvalidLayout,
    /// The one-time key has already signed a message.
    KeyReused,
    /// Every one-time key has signed a message.
    KeyExhausted,
    /// No signing randomness gave a valid codeword within the attempt limit.
    EncodingFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSignature => "invalid signature",
            Self::InvalidLength => "invalid slice length",
            Self::InvalidIndex => "slot or index is outside the key layout",
            Self::InvalidLayout => "invalid key layout",
            Self::KeyReused => "one-time key has already signed a message",
            Self::KeyExhausted => "every one-time key has signed a message",
            Self::EncodingFailed => "no signing randomness gave a valid codeword",
        })
    }
}

impl core::error::Error for Error {}
