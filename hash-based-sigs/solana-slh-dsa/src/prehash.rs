//! Pre-hash functions allowed by HashSLH-DSA (FIPS 205 section 10.3).

use crate::keccak::Sponge;
use crate::sha2::{Digest, Sha256, Sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreHash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
}

impl PreHash {
    /// Last byte of the NIST hash OID 2.16.840.1.101.3.4.2.x.
    fn oid_arc(self) -> u8 {
        match self {
            PreHash::Sha256 => 1,
            PreHash::Sha384 => 2,
            PreHash::Sha512 => 3,
            PreHash::Sha224 => 4,
            PreHash::Sha512_224 => 5,
            PreHash::Sha512_256 => 6,
            PreHash::Sha3_224 => 7,
            PreHash::Sha3_256 => 8,
            PreHash::Sha3_384 => 9,
            PreHash::Sha3_512 => 10,
            PreHash::Shake128 => 11,
            PreHash::Shake256 => 12,
        }
    }

    /// DER encoding of the OID (tag, length, value).
    pub fn oid(self) -> [u8; 11] {
        [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, self.oid_arc()]
    }

    /// Parses the ACVP-style algorithm names, e.g. `SHA2-512/256` or `SHAKE-128`.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "SHA2-224" => PreHash::Sha224,
            "SHA2-256" => PreHash::Sha256,
            "SHA2-384" => PreHash::Sha384,
            "SHA2-512" => PreHash::Sha512,
            "SHA2-512/224" => PreHash::Sha512_224,
            "SHA2-512/256" => PreHash::Sha512_256,
            "SHA3-224" => PreHash::Sha3_224,
            "SHA3-256" => PreHash::Sha3_256,
            "SHA3-384" => PreHash::Sha3_384,
            "SHA3-512" => PreHash::Sha3_512,
            "SHAKE-128" => PreHash::Shake128,
            "SHAKE-256" => PreHash::Shake256,
            _ => return None,
        })
    }

    /// `PH_M`: SHAKE128 yields 256 bits and SHAKE256 yields 512 bits.
    pub fn digest(self, msg: &[u8]) -> Vec<u8> {
        fn sha<D: Digest>(mut d: D, msg: &[u8], len: usize) -> Vec<u8> {
            d.update(msg);
            let mut out = vec![0u8; len];
            d.finalize_into(&mut out);
            out
        }
        fn sponge(mut s: Sponge, msg: &[u8], len: usize) -> Vec<u8> {
            s.update(msg);
            let mut out = vec![0u8; len];
            s.finalize_into(&mut out);
            out
        }
        match self {
            PreHash::Sha224 => sha(Sha256::new_224(), msg, 28),
            PreHash::Sha256 => sha(Sha256::new(), msg, 32),
            PreHash::Sha384 => sha(Sha512::new_384(), msg, 48),
            PreHash::Sha512 => sha(Sha512::new(), msg, 64),
            PreHash::Sha512_224 => sha(Sha512::new_512_224(), msg, 28),
            PreHash::Sha512_256 => sha(Sha512::new_512_256(), msg, 32),
            PreHash::Sha3_224 => sponge(Sponge::sha3(224), msg, 28),
            PreHash::Sha3_256 => sponge(Sponge::sha3(256), msg, 32),
            PreHash::Sha3_384 => sponge(Sponge::sha3(384), msg, 48),
            PreHash::Sha3_512 => sponge(Sponge::sha3(512), msg, 64),
            PreHash::Shake128 => sponge(Sponge::shake128(), msg, 32),
            PreHash::Shake256 => sponge(Sponge::shake256(), msg, 64),
        }
    }
}
