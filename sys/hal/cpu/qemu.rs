/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! The emulator's exit (feature `qemu`): how a test kernel ends QEMU with a status the smokes
//! read. Not an OpenBSD interface: OpenBSD's kernel never leaves its machine; under QEMU the
//! end of a run (init's last check, a panic's "Please press any key to reboot") is the
//! emulator's process exit instead, with [`ExitStatus::qemu_status`] as its status.
//!
//! [`ExitStatus`] is always compiled (the kernel's `reboot` and its boot code name it on every
//! build); [`exit`] only under feature `qemu`, so an image built without it holds no exit
//! instruction. arm64's is the semihosting `SYS_EXIT` (`arch/arm64/qemu.rs`); the host's
//! double panics with the status (`arch/host/qemu.rs`); amd64's, `isa-debug-exit`'s one port
//! write, is N10's (decision 44). Nothing in the name or the type says semihosting: both
//! machines share this boundary.
//!
//! [`TlbWindow`] (feature `qemu`, arm64, N7.2c c2) is the kernel's self-check of the
//! secondary CPUs' TLB shootdown (`kernel::dev::arm64::cpu`'s `selfcheck`, LZ's M11a exit
//! criterion, not OpenBSD's): a page of kernel space mapped to one of two pages, read by a
//! secondary CPU while the boot CPU moves it to the other, so the second read sees the new
//! page only if the invalidation was broadcast. LZ's `bsd` self-check mapped and read the
//! window itself with `pmap_kenter_pa`/`pmap_kremove` and raw volatile reads in `unsafe`
//! blocks; here the mapping goes through the kernel's `KernelMapper` token and the read is
//! `hal`'s one block (`arch/arm64/qemu.rs`), whose premise this type keeps.

/// The outcome a test kernel reports through [`exit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// Everything the run set out to do happened.
    Success,
    /// The kernel gave up; the serial transcript says why when a console was available.
    Failure,
}

impl ExitStatus {
    /// The process exit status QEMU reports for this outcome. Odd numbers, because amd64's
    /// `isa-debug-exit` device can only produce `(v << 1) | 1`; arm64 passes the same values
    /// through semihosting so `xtask smoke` checks one number on both.
    pub const fn qemu_status(self) -> u32 {
        match self {
            ExitStatus::Success => 33,
            ExitStatus::Failure => 35,
        }
    }
}

/// A page of kernel space that shows one of two pages (the self-check's window, see the
/// module's docs). From [`TlbWindow::new`] to its drop the window is always mapped, to `old`
/// first and to `new` after [`TlbWindow::remap`] (a replacement of the entry, never a gap:
/// `KernelMapper::kenter` replaces a valid entry and shoots it down); only the drop, which
/// owns the value, removes it. Both pages live for ever (leaked slices).
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "aarch64"))]
pub struct TlbWindow {
    /// The kernel's mapping token, which owns the window's space (`kernel::vm::km`).
    mapper: &'static crate::vm::pmap::KernelMapper,
    /// The window.
    va: sysdefs::base::types::Vaddr,
    /// The page the window moves to.
    new: sysdefs::base::types::Paddr,
}

#[cfg(all(feature = "qemu", target_os = "none", target_arch = "aarch64"))]
impl TlbWindow {
    /// The window at `va`, a page of kernel space the token's holder reserved with nothing
    /// mapped there (`km_alloc(PAGE_SIZE, &kv_any, &kp_none, &kd_waitok)`), mapped read-write
    /// to `old`'s page; `new`'s is the page [`TlbWindow::remap`] moves it to. `None` when a
    /// page is not a whole, page-aligned page of the kernel's memory or `va` is not
    /// page-aligned.
    pub fn new(
        mapper: &'static crate::vm::pmap::KernelMapper,
        va: sysdefs::base::types::Vaddr,
        old: &'static [core::sync::atomic::AtomicU32],
        new: &'static [core::sync::atomic::AtomicU32],
    ) -> Option<TlbWindow> {
        let page = sysdefs::base::param::PAGE_SIZE;
        let pa = |s: &'static [core::sync::atomic::AtomicU32]| {
            let a = s.as_ptr().addr();
            if !a.is_multiple_of(page) || s.len() * 4 < page {
                return None;
            }
            crate::vm::pmap::kernel().extract(sysdefs::base::types::Vaddr::new(a))
        };
        let (old, new) = (pa(old)?, pa(new)?);
        if !va.as_usize().is_multiple_of(page) {
            return None;
        }
        mapper.kenter(
            va,
            old,
            sysdefs::vm::mman::PROT_READ | sysdefs::vm::mman::PROT_WRITE,
        );
        Some(TlbWindow { mapper, va, new })
    }

    /// The first word of the page the window shows now, read through the window (volatile:
    /// each read goes through the translation).
    pub fn read(&self) -> u32 {
        crate::arch::current::qemu::read_window(self.va.as_usize())
    }

    /// The window moved to the `new` page: the entry replaced, its old translation shot down
    /// on every CPU (`pmap_kenter_pa` over a valid entry).
    pub fn remap(&self) {
        self.mapper.kenter(
            self.va,
            self.new,
            sysdefs::vm::mman::PROT_READ | sysdefs::vm::mman::PROT_WRITE,
        );
    }
}

#[cfg(all(feature = "qemu", target_os = "none", target_arch = "aarch64"))]
impl Drop for TlbWindow {
    /// `pmap_kremove(va, PAGE_SIZE)`: the window's space stays reserved (a boot-time test).
    fn drop(&mut self) {
        self.mapper.kremove(
            self.va,
            sysdefs::base::types::Vsize::new(sysdefs::base::param::PAGE_SIZE),
        );
    }
}

/// Ends the emulator, whose process exits with `status`'s [`ExitStatus::qemu_status`]. Never
/// returns: a machine without the emulator's handler is left parked with its interrupts
/// masked.
#[cfg(all(
    feature = "qemu",
    any(not(target_os = "none"), target_arch = "aarch64")
))]
pub fn exit(status: ExitStatus) -> ! {
    crate::arch::current::qemu::exit(status.qemu_status())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_statuses_are_odd_and_distinct() {
        assert_eq!(ExitStatus::Success.qemu_status(), 33);
        assert_eq!(ExitStatus::Failure.qemu_status(), 35);
        assert_eq!(ExitStatus::Success.qemu_status() % 2, 1);
        assert_eq!(ExitStatus::Failure.qemu_status() % 2, 1);
    }

    #[cfg(feature = "qemu")]
    #[test]
    #[should_panic(expected = "qemu exit 35")]
    fn the_host_double_reports_the_status() {
        exit(ExitStatus::Failure);
    }
}
/* </TESTS> */
