//! Best-effort wiping of secret material.

use core::sync::atomic::{compiler_fence, Ordering};

/// Plain integer types for which the all-zero bit pattern is the value zero.
pub trait Plain: Copy {}
impl Plain for u8 {}
impl Plain for u32 {}
impl Plain for u64 {}

/// Overwrites `buf` with zeros in a way the optimiser may not remove.
pub fn wipe<T: Plain>(buf: &mut [T]) {
    // SAFETY: `buf` is valid for `size_of_val` bytes and all-zero is a valid `Plain` value.
    unsafe { core::ptr::write_bytes(buf.as_mut_ptr(), 0, buf.len()) };
    // Pretend the zeroed memory is read so the stores cannot be eliminated as dead.
    core::hint::black_box(buf.as_mut_ptr());
    compiler_fence(Ordering::SeqCst);
}

/// [`wipe`] for a slice of fixed-size arrays.
pub fn wipe_nodes<T: Plain, const N: usize>(nodes: &mut [[T; N]]) {
    wipe(nodes.as_flattened_mut());
}
