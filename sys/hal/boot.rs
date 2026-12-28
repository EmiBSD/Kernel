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
//! The way from the boot loader's jump to the scheduler, as it can be watched: the zones a CPU
//! goes through while no console exists, their marks, and the image that dies in one of them
//! on purpose; and what the loader left, as the image gets it ([`LoaderArgs`]). Not an OpenBSD
//! file: the C's `locore0.S` and `initarm` are silent until `consinit`.
//!
//! **Where a boot died** (feature `qemu`). Every zone has a one-character mark, which goes to
//! the emulator's error output when a CPU reaches it, never to the console: the smokes' harness
//! prints it when a boot fails (`----- qemu stderr -----`). `_start` and the secondary CPUs'
//! entry make the first ones (`start.S`'s `ZONE`: `1` entered, `2` at EL1 with the early
//! vectors, `3` page tables built, `4` MMU on, `5` on the boot stack; `a`, `b`, `c` the same
//! three steps of a secondary CPU), Rust the others ([`Zone`]). [`early_write`] puts the text of
//! a `panic(9)` there too, which before `consinit` goes nowhere else.
//!
//! **An image that dies on purpose.** `cargo xtask smoke --kernel K --root R --boot-die MARK`
//! writes a mark into the image's copy of the kernel, in [`BOOT_DIE`]'s slot: the CPU that
//! reaches that zone dies there, as a failure of the zone would: an undefined instruction in
//! the assembly (the early vectors end the run with status 37), a panic or a parked CPU in Rust
//! ([`zone`] answers `true` and its caller does it). The `smoke-bootdie-*` recipes.
//!
//! Under `--accel hvf` the CPU is the host's and has no semihosting: nothing is written there,
//! and an image still dies where it was told to. amd64 has no such channel: [`early_write`]
//! writes on the first serial port until the console takes it, and there are no marks; of its zones
//! only a started processor's two (`d`, `e`) can be made to stop. Without the feature nothing is written,
//! [`zone`] is a constant `false` and the kernel holds neither the marks nor the slot.

use core::fmt;

use crate::arch::current::boot::BootRecord;
use crate::vm::pmap::KernelImage;
use sysdefs::base::types::{Paddr, Psize, Vaddr};

/// What the boot loader left, lent to the image's [`KernelStartFn`]. Made once, by the boot
/// CPU's landing, before any other Rust code runs; there is no public constructor and no copy,
/// so who has one is the boot, before the kernel's `main`.
#[repr(transparent)]
pub struct LoaderArgs(&'static BootRecord);

/// The image's first function, `kernel_start`, which `hal`'s `_start` calls by that name (decision
/// 74). The image pins its own to this type: `const _: KernelStartFn = kernel_start;`.
pub type KernelStartFn = extern "C" fn(LoaderArgs) -> !;

/// [`LoaderArgs::read_phys`] refused a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfReach;

impl LoaderArgs {
    /// The landing's one value.
    #[cfg(target_os = "none")]
    pub(crate) fn new(r: &'static BootRecord) -> Self {
        Self(r)
    }

    /// The record itself, for what one machine's loader alone passes (`arch/amd64/boot.rs`).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn record(&self) -> &'static BootRecord {
        self.0
    }

    /// The kernel image by section, as the link script places it and the loader loaded it.
    pub fn image(&self) -> KernelImage {
        self.0.image()
    }

    /// `esym`: the end of the symbols the loader put after the image.
    pub fn symbols_end(&self) -> Vaddr {
        self.0.symbols_end()
    }

    /// The block of memory the loader put the image in; what follows the symbols is free.
    pub fn load_block(&self) -> (Paddr, Psize) {
        self.0.load_block()
    }

    /// Where physical address 0 is in the direct map.
    pub fn direct_base(&self) -> Vaddr {
        self.0.direct_base()
    }

    /// Maps physical `[start, end)`, memory, in the direct map; `false` when it cannot reach all
    /// of it. Panics once the pmap has the tables (`hal::vm::pmap::bootstrap`).
    ///
    /// The range is mapped cached, and that it is memory is the caller's word, which is the
    /// loader's memory map's, trusted as the C trusts it: a map that names a device's addresses
    /// as memory would have the device's registers read through the cache. Nothing here can
    /// tell the two apart.
    pub fn direct_map(&self, start: u64, end: u64) -> bool {
        self.0.direct_map(start, end)
    }

    /// Copies what the loader or the firmware left at physical `pa` into `dst`. Refused, with
    /// `dst` untouched: a range [`LoaderArgs::direct_map`] did not map, one that touches the
    /// kernel's block or the device tree (which have their owners), and any once the pmap has the
    /// tables.
    pub fn read_phys(&self, pa: u64, dst: &mut [u8]) -> Result<(), OutOfReach> {
        self.0.read_phys(pa, dst)
    }
}

/// A step of the boot that Rust code reaches, by its mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Zone {
    /// The boot CPU's first Rust code.
    Landing = b'6',
    /// The image's own first function.
    KernelStart = b'7',
    /// The console works.
    Console = b'8',
    /// A secondary CPU's first Rust code.
    ApLanding = b'd',
    /// A secondary CPU let go by the boot CPU (`CPUF_GO`), before it reports that it runs.
    ApGo = b'e',
}

/// The status the emulator ends with when a CPU takes an exception before its landing
/// (`start.S`'s `early_trap`, feature `qemu`): not one of `hal::cpu::qemu::ExitStatus`'s, so
/// that a smoke tells it from a panic.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) const EARLY_TRAP_STATUS: u64 = 37;

/// The magic of [`BOOT_DIE`], which the image builder looks for in the kernel file
/// (`tools/xtask/src/efiboot.rs`, `DIE_MAGIC`: the same 16 bytes).
#[cfg(any(test, all(feature = "qemu", target_os = "none")))]
const DIE_MAGIC: [u8; 16] = *b"EMIBSD-BOOTDIE\0\0";
/// Where the mark is in [`BOOT_DIE`], right after the magic.
#[cfg(all(target_os = "none", any(feature = "qemu", target_arch = "aarch64")))]
pub(crate) const DIE_SLOT: usize = 16;

/// The zone this image dies in: the magic, then its mark, 0 in every image but one made with
/// `--boot-die`. A static of its own, not a byte of the self-test preset
/// (`kernel::selftest`): `start.S` reads it before the MMU is on, and an image may ask for
/// both. Atomics, and `start.S` names it, so no load of the slot is folded into the 0 the
/// compiler sees.
#[cfg(all(feature = "qemu", target_os = "none"))]
pub(crate) static BOOT_DIE: [core::sync::atomic::AtomicU8; DIE_SLOT + 1] = {
    let mut p = [const { core::sync::atomic::AtomicU8::new(0) }; DIE_SLOT + 1];
    let mut i = 0;
    while i < DIE_SLOT {
        p[i] = core::sync::atomic::AtomicU8::new(DIE_MAGIC[i]);
        i += 1;
    }
    p
};

/// The running CPU reached `z`: its mark is written. Whether this image must die here
/// (`--boot-die`): the caller then fails as the zone would, with a panic or a parked CPU.
/// Always `false` without feature `qemu`, and on the host.
#[inline]
pub fn zone(z: Zone) -> bool {
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "aarch64"))]
    {
        use core::sync::atomic::Ordering;
        crate::arch::current::qemu::write0(&[z as u8, 0]);
        // A read-modify-write: the compiler sees no store to the slot.
        BOOT_DIE[DIE_SLOT].fetch_or(0, Ordering::Relaxed) == z as u8
    }
    // amd64's marks would go to the console's own port: none there. The console ends the early
    // line, which is that port too. An image dies here as arm64's does, in Rust's zones.
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    {
        if matches!(z, Zone::Console) {
            crate::arch::current::qemu::close_early_line();
        }
        BOOT_DIE[DIE_SLOT].fetch_or(0, core::sync::atomic::Ordering::Relaxed) == z as u8
    }
    #[cfg(not(all(feature = "qemu", target_os = "none")))]
    {
        let _ = z;
        false
    }
}

/// `args` on the emulator's error output (feature `qemu`; nothing without it and on the host),
/// cut at 255 bytes: what `panic(9)` says before `consinit` reaches no other place. A NUL in
/// the text ends it.
pub fn early_write(args: fmt::Arguments<'_>) {
    #[cfg(all(feature = "qemu", target_os = "none"))]
    {
        let mut line = Line {
            buf: [0; 256],
            len: 0,
        };
        // `Line` never fails.
        let _ = fmt::Write::write_fmt(&mut line, args);
        crate::arch::current::qemu::write0(&line.buf);
    }
    #[cfg(not(all(feature = "qemu", target_os = "none")))]
    let _ = args;
}

/// A line cut at its buffer's length less the NUL that ends it.
#[cfg(any(test, all(feature = "qemu", target_os = "none")))]
struct Line {
    buf: [u8; 256],
    len: usize,
}

#[cfg(any(test, all(feature = "qemu", target_os = "none")))]
impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - 1 - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn a_long_line_is_cut_and_keeps_its_nul() {
        let mut l = Line {
            buf: [0; 256],
            len: 0,
        };
        write!(l, "panic: {}", "x".repeat(200)).unwrap();
        assert_eq!(l.len, 207);
        write!(l, "{}", "y".repeat(200)).unwrap();
        assert_eq!(l.len, 255);
        assert_eq!(&l.buf[205..209], b"xxyy");
        assert_eq!((l.buf[254], l.buf[255]), (b'y', 0));
        write!(l, "z").unwrap();
        assert_eq!((l.len, l.buf[255]), (255, 0));
    }

    #[test]
    fn no_zone_dies_on_the_host() {
        for z in [
            Zone::Landing,
            Zone::KernelStart,
            Zone::Console,
            Zone::ApLanding,
            Zone::ApGo,
        ] {
            assert!(!zone(z), "{z:?}");
        }
        early_write(format_args!("nothing"));
    }

    #[test]
    fn the_magic_is_sixteen_bytes() {
        assert_eq!(&DIE_MAGIC, b"EMIBSD-BOOTDIE\0\0");
    }
}
/* </TESTS> */
