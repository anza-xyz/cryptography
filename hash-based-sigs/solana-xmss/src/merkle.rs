//! Merkle trees over one-time public keys.
//!
//! The nodes at level 0 are the one-time public keys and the root is at the
//! level equal to the height of the tree.

use crate::hash::{TreeTweak, TweakableHash};
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};

/// Largest supported tree height. Leaf indices are 32 bits.
pub const MAX_HEIGHT: u32 = 32;

/// Computes the root of the tree whose level 0 is `leaf(0)`, `leaf(1)`, up to
/// `leaf(2^height - 1)`.
pub fn root<H: TweakableHash<N>, const N: usize>(
    parameter: &H::Parameter,
    height: u32,
    leaf: impl FnMut(u32) -> [u8; N],
) -> [u8; N] {
    traverse::<H, N>(parameter, height, leaf, |_, _, _| {})
}

/// Computes the root from the node at `index` of level 0 and its
/// authentication path, which holds the sibling of each node between that
/// node and the root.
pub fn root_from_path<H: TweakableHash<N>, const N: usize>(
    parameter: &H::Parameter,
    mut index: u32,
    node: &[u8; N],
    path: &[[u8; N]],
) -> [u8; N] {
    let mut node = *node;
    for (level, sibling) in path.iter().enumerate() {
        let tweak = TreeTweak {
            level: level as u8 + 1,
            index: index >> 1,
        };
        node = if index & 1 == 0 {
            H::node(parameter, tweak, &node, sibling)
        } else {
            H::node(parameter, tweak, sibling, &node)
        };
        index >>= 1;
    }
    node
}

/// Computes the root like [`root`] and passes the level, index and value of
/// every node of the tree to `visit`.
fn traverse<H: TweakableHash<N>, const N: usize>(
    parameter: &H::Parameter,
    height: u32,
    mut leaf: impl FnMut(u32) -> [u8; N],
    mut visit: impl FnMut(u32, u32, &[u8; N]),
) -> [u8; N] {
    assert!(height <= MAX_HEIGHT);
    // The left sibling at each level that is waiting for its right sibling.
    let mut pending = [[0; N]; MAX_HEIGHT as usize + 1];
    for leaf_index in 0..1u64 << height {
        let mut index = leaf_index as u32;
        let mut level = 0;
        let mut node = leaf(index);
        visit(level, index, &node);
        while index & 1 == 1 {
            index >>= 1;
            level += 1;
            let tweak = TreeTweak {
                level: level as u8,
                index,
            };
            node = H::node(parameter, tweak, &pending[level as usize - 1], &node);
            visit(level, index, &node);
        }
        pending[level as usize] = node;
    }
    pending[height as usize]
}

/// A Merkle tree with every node in memory.
#[cfg(feature = "alloc")]
pub struct MerkleTree<const N: usize> {
    levels: Vec<Vec<[u8; N]>>,
}

#[cfg(feature = "alloc")]
impl<const N: usize> MerkleTree<N> {
    /// Builds the tree whose level 0 is `leaf(0)`, `leaf(1)`, up to
    /// `leaf(2^height - 1)`.
    pub fn new<H: TweakableHash<N>>(
        parameter: &H::Parameter,
        height: u32,
        leaf: impl FnMut(u32) -> [u8; N],
    ) -> Self {
        assert!(height <= MAX_HEIGHT);
        let mut levels: Vec<_> = (0..=height)
            .map(|level| vec![[0; N]; 1 << (height - level)])
            .collect();
        traverse::<H, N>(parameter, height, leaf, |level, index, node| {
            levels[level as usize][index as usize] = *node;
        });
        Self { levels }
    }

    pub fn height(&self) -> u32 {
        self.levels.len() as u32 - 1
    }

    pub fn root(&self) -> &[u8; N] {
        &self.levels[self.levels.len() - 1][0]
    }

    /// The nodes at level 0.
    pub fn leaves(&self) -> &[[u8; N]] {
        &self.levels[0]
    }

    /// The authentication path of the node at `index` of level 0.
    ///
    /// Panics if `index` is not less than the number of leaves.
    pub fn path(&self, index: u32) -> impl Iterator<Item = [u8; N]> + '_ {
        assert!(u64::from(index) < 1 << self.height());
        self.levels[..self.levels.len() - 1]
            .iter()
            .enumerate()
            .map(move |(level, nodes)| nodes[(index >> level ^ 1) as usize])
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::hash::DigestHash;
    use sha2::Sha256;

    type Hash = DigestHash<Sha256, 24, 24>;

    const PARAMETER: [u8; 24] = [1; 24];

    fn leaf(index: u32) -> [u8; 24] {
        let mut leaf = [0; 24];
        leaf[..4].copy_from_slice(&index.to_be_bytes());
        leaf
    }

    fn node(level: u8, index: u32, left: &[u8; 24], right: &[u8; 24]) -> [u8; 24] {
        Hash::node(&PARAMETER, TreeTweak { level, index }, left, right)
    }

    fn from_path(index: u32, node: &[u8; 24], path: &[[u8; 24]]) -> [u8; 24] {
        root_from_path::<Hash, 24>(&PARAMETER, index, node, path)
    }

    #[test]
    fn root_matches_a_tree_built_by_hand() {
        let left = node(1, 0, &leaf(0), &leaf(1));
        let right = node(1, 1, &leaf(2), &leaf(3));
        let expected = node(2, 0, &left, &right);

        assert_eq!(root::<Hash, 24>(&PARAMETER, 2, leaf), expected);
        assert_eq!(root::<Hash, 24>(&PARAMETER, 0, leaf), leaf(0));

        let tree = MerkleTree::new::<Hash>(&PARAMETER, 2, leaf);
        assert_eq!(tree.height(), 2);
        assert_eq!(tree.root(), &expected);
        assert_eq!(tree.leaves(), [leaf(0), leaf(1), leaf(2), leaf(3)]);
        assert!(tree.path(2).eq([leaf(3), left]));
    }

    #[test]
    fn paths_lead_to_the_root() {
        for height in 0..6 {
            let tree = MerkleTree::new::<Hash>(&PARAMETER, height, leaf);
            assert_eq!(tree.root(), &root::<Hash, 24>(&PARAMETER, height, leaf));
            for index in 0..1 << height {
                let path: Vec<_> = tree.path(index).collect();
                assert_eq!(&from_path(index, &leaf(index), &path), tree.root());
                assert_ne!(&from_path(index, &leaf(index + 1), &path), tree.root());
                if height > 0 {
                    assert_ne!(&from_path(index ^ 1, &leaf(index), &path), tree.root());
                    assert_ne!(&from_path(index, &leaf(index), &path[1..]), tree.root());
                }
            }
        }
    }
}
