//! Hash-function address (ADRS) from FIPS 205 section 4.2.

pub const WOTS_HASH: u32 = 0;
pub const WOTS_PK: u32 = 1;
pub const TREE: u32 = 2;
pub const FORS_TREE: u32 = 3;
pub const FORS_ROOTS: u32 = 4;
pub const WOTS_PRF: u32 = 5;
pub const FORS_PRF: u32 = 6;

/// Eight 32-bit words in host order: layer, tree (3 words), type, then three type-specific words.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Adrs(pub [u32; 8]);

impl Adrs {
    #[inline(always)]
    pub fn new(layer: u32, tree: u64, ty: u32) -> Self {
        Adrs([layer, 0, (tree >> 32) as u32, tree as u32, ty, 0, 0, 0])
    }

    /// Changes the type and clears the three type-specific words.
    #[inline(always)]
    pub fn set_type(&mut self, ty: u32) {
        self.0[4] = ty;
        self.0[5] = 0;
        self.0[6] = 0;
        self.0[7] = 0;
    }

    #[inline(always)]
    pub fn set_keypair(&mut self, v: u32) {
        self.0[5] = v;
    }

    #[inline(always)]
    pub fn set_chain(&mut self, v: u32) {
        self.0[6] = v;
    }

    #[inline(always)]
    pub fn set_hash(&mut self, v: u32) {
        self.0[7] = v;
    }

    #[inline(always)]
    pub fn set_height(&mut self, v: u32) {
        self.0[6] = v;
    }

    #[inline(always)]
    pub fn set_index(&mut self, v: u32) {
        self.0[7] = v;
    }

    /// The full 32-byte big-endian encoding (used by the SHAKE instantiation).
    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, w) in self.0.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// The 22-byte compressed encoding ADRSc (used by the SHA-2 instantiation).
    #[inline(always)]
    pub fn compressed(&self) -> [u8; 22] {
        let w = &self.0;
        let mut out = [0u8; 22];
        out[0] = w[0] as u8;
        out[1..5].copy_from_slice(&w[2].to_be_bytes());
        out[5..9].copy_from_slice(&w[3].to_be_bytes());
        out[9] = w[4] as u8;
        out[10..14].copy_from_slice(&w[5].to_be_bytes());
        out[14..18].copy_from_slice(&w[6].to_be_bytes());
        out[18..22].copy_from_slice(&w[7].to_be_bytes());
        out
    }
}
