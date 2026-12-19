//! Hooks for checking constant-time behaviour with Valgrind's Memcheck ("ctgrind").
//!
//! The test marks secret bytes as undefined; Memcheck then reports every branch and memory index
//! computed from them. Values the standard allows to leak pass through [`declassify`] first. With
//! the `ct-testing` feature off, and outside Valgrind, the hooks do nothing.

/// Marks `value` as public: the signing code calls this on each value it is about to branch on.
#[inline(always)]
pub fn declassify<T: ?Sized>(value: &T) {
    #[cfg(feature = "ct-testing")]
    valgrind::request(valgrind::MAKE_MEM_DEFINED, value);
    #[cfg(not(feature = "ct-testing"))]
    let _ = value;
}

/// Marks `value` as secret.
#[cfg(feature = "ct-testing")]
pub fn classify<T: ?Sized>(value: &T) {
    valgrind::request(valgrind::MAKE_MEM_UNDEFINED, value);
}

/// Overwrites `bytes` with zeros the way `zeroize` does, with volatile writes followed by a
/// compiler fence, but in large aligned writes where it can. `zeroize` writes a byte slice one
/// byte at a time, about a byte per cycle; a volatile write of an aligned kilobyte compiles to
/// wide stores, several times faster.
pub fn wipe(bytes: &mut [u8]) {
    #[repr(C, align(64))]
    struct Large([u8; 1024]);
    #[repr(C, align(64))]
    struct Small([u8; 64]);
    let head = bytes.as_ptr().align_offset(64).min(bytes.len());
    let (head, rest) = bytes.split_at_mut(head);
    let (large, rest) = rest.as_chunks_mut::<1024>();
    let (small, tail) = rest.as_chunks_mut::<64>();
    for block in large {
        // SAFETY: `block` starts at a multiple of 64 and holds 1024 bytes: a valid `Large`.
        unsafe { core::ptr::write_volatile(block.as_mut_ptr().cast::<Large>(), Large([0; 1024])) };
    }
    for block in small {
        // SAFETY: `block` starts at a multiple of 64 and holds 64 bytes: a valid `Small`.
        unsafe { core::ptr::write_volatile(block.as_mut_ptr().cast::<Small>(), Small([0; 64])) };
    }
    for byte in head.iter_mut().chain(tail) {
        // SAFETY: `byte` is a valid `u8`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "ct-testing")]
mod valgrind {
    /// Memcheck client requests (`memcheck.h`): the tool base `'M' 'C'` plus the request index.
    pub const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
    pub const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

    /// Issues a client request over the bytes of `value`. The instruction sequence is the one
    /// `valgrind.h` defines; outside Valgrind it does nothing.
    pub fn request<T: ?Sized>(code: usize, value: &T) {
        let args = [code, core::ptr::from_ref(value).cast::<u8>() as usize, core::mem::size_of_val(value), 0, 0, 0];
        // SAFETY: the sequences only rotate a scratch register by a total of 128 bits and
        // execute a no-op; Valgrind reads `args`, which outlives the request.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                inout("rdi") 0usize => _,
                in("rax") args.as_ptr(),
                inout("rdx") 0usize => _,
                options(nostack),
            );
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                inout("x12") 0usize => _,
                in("x4") args.as_ptr(),
                inout("x3") 0usize => _,
                options(nostack),
            );
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = args;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wipe_clears_exactly_the_slice() {
        let mut buf = [0xa5u8; 3000];
        for start in [0, 1, 63, 64, 65, 100] {
            for len in [0, 1, 63, 64, 65, 1023, 1024, 1090, 2500] {
                buf.fill(0xa5);
                super::wipe(&mut buf[start..start + len]);
                assert!(buf[..start].iter().all(|&b| b == 0xa5), "{start} {len}");
                assert!(buf[start..start + len].iter().all(|&b| b == 0), "{start} {len}");
                assert!(buf[start + len..].iter().all(|&b| b == 0xa5), "{start} {len}");
            }
        }
    }
}
