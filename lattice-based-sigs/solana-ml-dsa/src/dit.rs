//! Data-independent timing mode of the CPU.
//!
//! AArch64 cores are allowed to make the timing of ordinary instructions depend on their operands
//! unless `PSTATE.DIT` is set, and Apple's do: with DIT clear, an Apple M4 decodes an all-zero
//! signing key measurably faster than a random one through branch-free code (see the `dudect`
//! measurements). Every operation that handles secrets therefore runs under a [`Guard`].

/// Sets `PSTATE.DIT` for its lifetime, on CPUs that have it, and restores the previous state when
/// dropped. Does nothing on other architectures.
pub struct Guard {
    /// Whether DIT has to be cleared again.
    #[cfg(target_arch = "aarch64")]
    clear: bool,
}

#[cfg(target_arch = "aarch64")]
mod aarch64 {
    use core::arch::asm;

    cpufeatures::new!(dit, "dit");

    /// `PSTATE.DIT` as read through the `DIT` system register.
    const DIT_BIT: u64 = 1 << 24;

    impl super::Guard {
        pub fn new() -> Self {
            if !dit::get() {
                return Self { clear: false };
            }
            let state: u64;
            // SAFETY: the CPU has FEAT_DIT, which makes the register readable and writable at
            // EL0. The instructions are written as encodings so that they assemble without the
            // target feature: `mrs x, DIT` and `msr DIT, #1`.
            unsafe {
                asm!("mrs {}, S3_3_C4_C2_5", ".inst 0xd503415f", out(reg) state, options(nomem, nostack, preserves_flags));
            }
            Self { clear: state & DIT_BIT == 0 }
        }
    }

    impl Drop for super::Guard {
        fn drop(&mut self) {
            if self.clear {
                // SAFETY: `clear` is only set when the CPU has FEAT_DIT. This is `msr DIT, #0`.
                unsafe { asm!(".inst 0xd503405f", options(nomem, nostack, preserves_flags)) }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn enabled() -> bool {
            let state: u64;
            // SAFETY: only called when the CPU has FEAT_DIT.
            unsafe { asm!("mrs {}, S3_3_C4_C2_5", out(reg) state, options(nomem, nostack, preserves_flags)) };
            state & DIT_BIT != 0
        }

        #[test]
        fn guard_sets_and_restores() {
            if !dit::get() {
                return;
            }
            assert!(!enabled());
            {
                let _outer = crate::dit::Guard::new();
                assert!(enabled());
                {
                    let _inner = crate::dit::Guard::new();
                    assert!(enabled());
                }
                // The inner guard found DIT set and must leave it set.
                assert!(enabled());
            }
            assert!(!enabled());
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
impl Guard {
    pub fn new() -> Self {
        Self {}
    }
}
