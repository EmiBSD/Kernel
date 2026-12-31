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
//! write (`arch/amd64/qemu.rs`). Nothing in the name or the type says semihosting: both
//! machines share this boundary.
//!
//! [`TlbWindow`] (feature `qemu`, N7.2c c2) is the kernel's self-check of the
//! secondary CPUs' TLB shootdown (`kernel::dev::arm64::cpu`'s `selfcheck`, LZ's M11a exit
//! criterion, not OpenBSD's): a page of kernel space mapped to one of two pages, read by a
//! secondary CPU while the boot CPU moves it to the other, so the second read sees the new
//! page only if the invalidation was broadcast. LZ's `bsd` self-check mapped and read the
//! window itself with `pmap_kenter_pa`/`pmap_kremove` and raw volatile reads in `unsafe`
//! blocks; here the mapping goes through the kernel's `KernelMapper` token and the read is
//! `hal`'s one block (`arch/arm64/qemu.rs`), whose premise this type keeps. Since N9.13 the
//! boot's check of the kernel pmap uses it too, and writes through it ([`TlbWindow::write`]).
//!
//! [`phys_word`] and [`fault_read`] (feature `qemu`, N9.13) are the two reads the boot's
//! self-tests (`kernel::selftest`) cannot make in safe code: the word that is in a page of
//! memory now, whoever owns the page, and a word that is not there at all, for the kernel's
//! fatal trap. Both are one load instruction (`arch/arm64/qemu.rs`) at an address checked
//! here, never one of the device window's (`probe_allowed`), whose registers a load could
//! change. An image built without the feature holds neither.
//!
//! [`nmi_and_back`] and [`push_on_guard`] (feature `qemu`, amd64, N10.4.3) are the two traps that
//! take a stack of their own, provoked: one that is served and one that ends the kernel.
//! [`refuse_way_out`] (N10.4.11) has the processor refuse a way out to a program, and
//! [`way_out_by_address`] (N10.4.12) says by which instruction one went. The four
//! `fpu_*` (N10.4.6) fill and read the floating point registers, which safe code cannot name.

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
#[cfg(all(feature = "qemu", target_os = "none"))]
pub struct TlbWindow {
    /// The kernel's mapping token, which owns the window's space (`kernel::vm::km`).
    mapper: &'static crate::vm::pmap::KernelMapper,
    /// The window.
    va: sysdefs::base::types::Vaddr,
    /// The page the window moves to.
    new: sysdefs::base::types::Paddr,
}

#[cfg(all(feature = "qemu", target_os = "none"))]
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

    /// The window's address, for the checks of what the kernel pmap says of it.
    pub fn va(&self) -> sysdefs::base::types::Vaddr {
        self.va
    }

    /// `word` written as the first word of the page the window shows now, through the
    /// window. The page's own slice sees it as a relaxed store to its first element. The
    /// window's address is the holder's alone (`kernel::vm::km` reserved it for
    /// [`TlbWindow::new`] and maps nothing else there), so the page is `old`'s or `new`'s.
    pub fn write(&self, word: u32) {
        crate::arch::current::qemu::write_window(self.va.as_usize(), word);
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

#[cfg(all(feature = "qemu", target_os = "none"))]
impl Drop for TlbWindow {
    /// `pmap_kremove(va, PAGE_SIZE)`: the window's space stays reserved (a boot-time test).
    fn drop(&mut self) {
        self.mapper.kremove(
            self.va,
            sysdefs::base::types::Vsize::new(sysdefs::base::param::PAGE_SIZE),
        );
    }
}

/// Whether the probes may load the eight bytes at `va`: a multiple of eight, outside the
/// device window (`KernelMapper::device_va`'s space), where a load reads a device's register
/// and may change the device (a FIFO popped, an interrupt acknowledged).
/// The machines' probes ask it; the host's double reads nothing.
#[cfg(all(feature = "qemu", any(test, target_os = "none")))]
pub(crate) fn probe_allowed(va: sysdefs::base::types::Vaddr) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        use crate::arch::current::pmap::Backend;
        use crate::vm::pmap::PmapBackend as _;

        if Backend::in_device_window(va) {
            return false;
        }
    }
    va.as_usize().is_multiple_of(size_of::<u64>())
}

/// The eight bytes at physical address `pa` as they are now, read through the direct map:
/// `None` when `pa` is not a multiple of eight or the direct map does not reach it. Which
/// pages are the kernel's to ask about is the caller's question (`PHYS_TO_VM_PAGE`): the
/// direct map is whole gigabytes, so a hole in the memory of one, or the rest of the last
/// one, is mapped with nothing behind it. A load there is an external abort on arm64,
/// `panic(9)` in the trap; on amd64 it answers whatever the bus gives. The answer may be out of
/// date as soon as it is given, if someone else writes the page. The host's double answers
/// `None`.
#[cfg(feature = "qemu")]
pub fn phys_word(pa: sysdefs::base::types::Paddr) -> Option<u64> {
    use crate::vm::pmap::{direct_map, direct_unmap};

    let va = direct_map(pa);
    if direct_unmap(va) != Some(pa) {
        return None;
    }
    crate::arch::current::qemu::probe_word(va.as_usize())
}

/// Reads the eight bytes at `va`, a kernel address with nothing mapped at it, so that the
/// kernel takes the fault it would take for a dangling pointer. `None`, and no read, when `va`
/// is not a multiple of eight, is not in the kernel's half, is in the device window, or is
/// mapped (this is no way to read kernel memory); otherwise it returns only if the fault was
/// served. The caller owns `va` (space it reserved, `km_alloc(kv_any, kp_none)`), so nobody
/// maps it between the question and the load; for one that does not, the answer may be a
/// number out of whatever page, or device, was mapped there meanwhile. The host's double
/// answers `None`.
#[cfg(feature = "qemu")]
pub fn fault_read(va: sysdefs::base::types::Vaddr) -> Option<u64> {
    use crate::arch::current::vmparam::{VM_MAX_KERNEL_ADDRESS, VM_MIN_KERNEL_ADDRESS};

    let kernel = (VM_MIN_KERNEL_ADDRESS..VM_MAX_KERNEL_ADDRESS).contains(&va.as_usize());
    if !kernel || crate::vm::pmap::kernel().extract(va).is_some() {
        return None;
    }
    crate::arch::current::qemu::probe_word(va.as_usize())
}

/// Takes a non-maskable interrupt, whose stack and way out are its own, and says whether the code it
/// interrupted has its registers back. Its handler goes to the debugger, when there is one.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn nmi_and_back() -> bool {
    crate::arch::current::qemu::nmi_and_back()
}

/// Ends this kernel by a stack that runs over: a push into the page under the boot stack, which is
/// not mapped, is a double fault, and a double fault is fatal.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn push_on_guard() -> ! {
    crate::arch::current::qemu::push_on_guard()
}

/// The running thread's first way out to a program that `execve` has just given it will be refused by
/// the processor, in the kernel: the fault must reach the program as a trap of its own, with the
/// program's `%gs` and the kernel's stack as every trap finds them. The trap says so on the console.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn refuse_way_out() {
    crate::arch::current::qemu::refuse_way_out();
}

/// From now on, the way out to an address that no program has goes by that address alone, whichever
/// system call set it, and by which instruction it went is said on the console once the program's
/// fault is there: `sysretq` must never be given one.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn way_out_by_address() {
    crate::arch::current::qemu::way_out_by_address();
}

/// `seed`'s numbers in every floating point register of the running thread, whose they are from here
/// on ([`fpu_restore`]). Whether the processor took them.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_fill(seed: u64) -> bool {
    crate::arch::current::fpu::restore_current();
    crate::arch::current::qemu::fpu_fill(seed)
}

/// Whether the floating point registers of this CPU hold [`fpu_fill`]'s numbers for `seed` now;
/// without one, whether they are the clean ones, with nothing of any thread.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_holds(seed: Option<u64>) -> bool {
    crate::arch::current::qemu::fpu_holds(seed)
}

/// The x87 unit's instruction and data pointers are something: an instruction with an operand in
/// memory, that changes nothing [`fpu_fill`] wrote.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_mark() {
    crate::arch::current::qemu::fpu_mark();
}

/// The x87 unit's instruction pointer, data pointer and opcode, the low halves of the first two.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_pointers() -> (u32, u32, u16) {
    crate::arch::current::qemu::fpu_pointers()
}

/// Whether the kernel resets those three before every load; if not, the processor says that its
/// loads write them, which the emulator's do not.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_load_resets() -> bool {
    crate::arch::current::qemu::fpu_load_resets()
}

/// The running thread's floating point registers in the CPU, as the way back to user mode puts them
/// there. Whether they had left it since: a switch, or the kernel's own use, saved them.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_restore() -> bool {
    crate::arch::current::fpu::restore_current()
}

/// Whether a thread that begins with a new program's state has it in its registers and in its saved
/// area, whatever was in both.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_begins() -> bool {
    crate::arch::current::qemu::fpu_begins()
}

/// Whether a floating point state that no processor takes is refused, and leaves the clean one in the
/// registers and in the area it was in. The running thread's own are not in the CPU after it.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn fpu_refuses() -> bool {
    crate::arch::current::qemu::fpu_refuses()
}

/// Ends the emulator, whose process exits with `status`'s [`ExitStatus::qemu_status`]. Never
/// returns: a machine without the emulator's handler is left parked with its interrupts
/// masked.
#[cfg(feature = "qemu")]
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

    #[cfg(feature = "qemu")]
    #[test]
    fn the_host_double_has_no_word_to_give() {
        use sysdefs::base::types::{Paddr, Vaddr};

        assert_eq!(phys_word(Paddr::new(0x1000)), None);
        assert_eq!(phys_word(Paddr::new(0x1004)), None, "not aligned");
        // An address of this process is not the kernel's.
        let here = 0u64;
        assert_eq!(fault_read(Vaddr::new((&raw const here).addr())), None);
    }

    /// The device window is `device_va`'s: its first and last words, and none on either side.
    #[cfg(all(feature = "qemu", target_arch = "aarch64"))]
    #[test]
    fn the_probes_refuse_the_device_window_and_a_ragged_address() {
        use crate::arch::host::pmap::{DEVICE_BASE, DEVICE_SIZE};
        use sysdefs::base::types::Vaddr;

        let end = DEVICE_BASE + DEVICE_SIZE;
        for (va, allowed) in [
            (DEVICE_BASE - 8, true),
            (DEVICE_BASE, false),
            (end - 8, false),
            (end, true),
            (end + 4, false),
        ] {
            assert_eq!(probe_allowed(Vaddr::new(va)), allowed, "{va:#x}");
        }
    }
}
/* </TESTS> */
