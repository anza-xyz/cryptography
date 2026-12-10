//! The signed message: data plus an optional FIPS 204 context string.

use solana_tsig_core::{Error, Result};

/// Longest context FIPS 204 allows, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A message to sign with ML-DSA: `data` bound to a domain-separating `context`.
///
/// The signature commits to `mu = H(tr || 0 || |context| || context || data)`, so it only
/// verifies under the same context. [`Message::new`] uses the empty context of plain ML-DSA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    context: Vec<u8>,
    data: Vec<u8>,
}

impl Message {
    /// A message with the empty context.
    pub fn new(data: impl Into<Vec<u8>>) -> Self {
        Self {
            context: Vec::new(),
            data: data.into(),
        }
    }

    /// A message with a context of at most [`MAX_CONTEXT_LEN`] bytes.
    pub fn with_context(context: impl Into<Vec<u8>>, data: impl Into<Vec<u8>>) -> Result<Self> {
        let context = context.into();
        if context.len() > MAX_CONTEXT_LEN {
            return Err(Error::InvalidParameters("context longer than 255 bytes"));
        }
        Ok(Self {
            context,
            data: data.into(),
        })
    }

    /// The context string.
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// The message bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}
