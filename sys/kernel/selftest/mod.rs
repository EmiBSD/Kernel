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
//! The boot's self-tests (feature `qemu`): a project helper, not OpenBSD code.
//!
//! Each check exercises a subsystem right after `main()` brought it up, on the machine, and
//! prints one line that `xtask smoke` asserts (`selftest: <what> ok`, or a `FAILED` form that
//! says what was seen). They prove what no host test can: the real pmap, the traps, the clock
//! and device interrupts, the per-CPU caches under several processors. The whole directory is
//! behind one `cfg(feature = "qemu")`, its declaration in the crate's root: a kernel built
//! without it (every release) holds none of this code and none of these lines.
//!
//! | File | Checks |
//! |---|---|
//! | [`mem`] | the kernel pmap, the faults that the kernel goes on from, malloc(9) and pool(9), mappings used again, the buffer cache, the pager map, the mbuf pools; the pages that a crash dump is known by (amd64) |
//! | [`sched`] | threads that hand each other a turn, the CPUs that run, the task queues, the pools and uvm under every CPU (`mpstress`); a thread that keeps acpi(4)'s lock |
//! | [`time`] | `hz`, a timeout, each CPU's clock interrupt; what a wait is by another clock, and the date of the battery's (amd64) |
//! | [`dev`] | a fatal kernel fault, the console's tty and its receive interrupt |
//! | `disk` | the first disk read, written and read back, each transfer by its interrupt (amd64) |
//! | `com` | the serial port's tty, its receive and transmit interrupts, `/dev/cons` (amd64) |
//! | `fpu` | two threads and what each has in its floating point registers (amd64) |
//! | `ipi` | what the processors tell one another: an interrupt, a page that they must forget (amd64) |
//! | `intr` | an interrupt that waits for the level, one that comes in while a handler runs (amd64) |
//! | `pci` | a device's interrupt by its pin, by MSI and by MSI-X (amd64) |
//! | [`net`] | the first Ethernet interface configured and pinged through, vio(4)'s interrupts |
//!
//! `main()` calls each by name, at its place. The checks of the default boot always run; the
//! others wait for a request, a `selftest=WORD` of the [preset](preset_apply): the image
//! builder's `--selftest WORD` writes it into the image's copy of the kernel. The frame
//! buffer's two (`selftest=fb`, `selftest=wscons`) are in `kernel::dev::rasops::fbtest`,
//! bus_dma(9)'s in `kernel::dev::bus_dma`; only the requests of the first are here. What a
//! check needs of the hardware and safe code cannot do is a probe of `hal::cpu::qemu`.
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - LZ's one file of `bsd` (`kern/selftest.rs`, 35 `unsafe`) is this directory, without
//!   `unsafe`: the raw pointers through kernel mappings are owned pages, pager windows and
//!   `hal`'s probes; the parked mbufs, `MbufBox`; the raw ioctl arguments, typed requests.
//! - The request flags, each an `AtomicBool` with its own search, are one word of bits
//!   and one table ([`REQUESTS`]).
//! - The preset ([`PRESET`]) and its reader keep their shape: `xtask` finds the magic in the
//!   kernel's file.
//! - LZ's `rd_check` (a line on the ramdisk's superblock) is gone: no smoke read it, and every
//!   boot of `bsd.rd` mounts that disk as its root (N13-D1). Its `bus_dma_check`, which only
//!   amd64 still compiled, is the kernel's `bus_dma_selftest`.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use crate::kern::{Kern, PROC0};
use crate::proc::Thread;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod com;
pub mod dev;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod disk;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod fpu;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod intr;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod ipi;
pub mod mem;
pub mod net;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub mod pci;
pub mod sched;
pub mod time;

/// The first bytes of [`PRESET`], which the image builder looks for in the kernel file
/// (`tools/xtask/src/efiboot.rs`, `PRESET_MAGIC`: the same 16 bytes).
const PRESET_MAGIC: [u8; 16] = *b"EMIBSD-SELFTEST\0";
/// The bytes of [`PRESET`] after its magic: the words the image builder writes.
const PRESET_SLOT: usize = 48;

/// The self-test preset of this kernel file: [`PRESET_MAGIC`], then [`PRESET_SLOT`] bytes
/// that `cargo xtask efiboot-image --selftest WORD` (and `smoke --root ... --selftest WORD`)
/// fills in the image's copy of the kernel with `selftest=WORD`, NUL padded, as rdsetroot(8)
/// writes the ramdisk into a `bsd.rd` and `config -e` a kernel's settings before it boots:
/// boot(8) passes the kernel only its flags (`exec.c`), so a test word has no channel on its
/// command line. All zero: no self-test asked. The bytes are atomics, so the kernel stores to
/// the static ([`preset_apply`]) and none of its loads can be folded into the initial value
/// the compiler sees; a patched file is read as patched.
static PRESET: [AtomicU8; PRESET_MAGIC.len() + PRESET_SLOT] = preset_init(PRESET_MAGIC);

/// `selftest=trap`: [`dev::trap_bad_access`].
const TRAP: u32 = 1 << 0;
/// `selftest=uart`: [`dev::uart_echo`].
const UART: u32 = 1 << 1;
/// `selftest=clock`: [`time::clock_check`].
const CLOCK: u32 = 1 << 2;
/// `selftest=kthread`: [`sched::kthread_pingpong`].
const KTHREAD: u32 = 1 << 3;
/// `selftest=taskq`: [`sched::taskq_check`].
const TASKQ: u32 = 1 << 4;
/// `selftest=vio`: [`net::vio_check`].
const VIO: u32 = 1 << 5;
/// `selftest=mpstress`: [`sched::mpstress`].
const MPSTRESS: u32 = 1 << 6;
/// `selftest=fb`: `kernel::dev::rasops::fbtest::fb_check`.
const FB: u32 = 1 << 7;
/// `selftest=wscons`: `kernel::dev::rasops::fbtest::wscons_grid`.
const WSCONS: u32 = 1 << 8;
/// `selftest=tpm`: `tpm_selftest`, a `TPM2_SelfTest` through tpm0's own command path, whose
/// response code `smoke-tpm` checks (amd64's, N10).
const TPM: u32 = 1 << 9;
/// `selftest=special`: `dev::special_stacks`, amd64's.
const SPECIAL: u32 = 1 << 10;
/// `selftest=fpu`: `fpu::fpu_check`, amd64's.
const FPU: u32 = 1 << 11;
/// `selftest=intr`: `intr::intr_check`, amd64's.
const INTR: u32 = 1 << 12;
/// `selftest=pci`: `pci::pci_check`, amd64's.
const PCI: u32 = 1 << 13;
/// `selftest=iretq`: `hal::cpu::qemu::refuse_way_out`, amd64's.
const IRETQ: u32 = 1 << 14;
/// `selftest=disk`: `disk::disk_check`, amd64's.
const DISK: u32 = 1 << 15;
/// `selftest=com`: `com::com_check`, amd64's.
const COM: u32 = 1 << 16;
/// `selftest=sysret`: `hal::cpu::qemu::way_out_by_address`, amd64's.
const SYSRET: u32 = 1 << 17;
/// `selftest=tlb`: `ipi::tlb_check`, amd64's.
const TLB: u32 = 1 << 18;
/// `selftest=acpilock`: [`sched::keep_acpi_lock`].
const ACPILOCK: u32 = 1 << 19;
/// `selftest=dump`: `mem::dump_marks`, amd64's.
const DUMP: u32 = 1 << 20;
/// `selftest=silent`: `ipi::silence_one`, amd64's.
const SILENT: u32 = 1 << 21;
/// `selftest=storm`: `ipi::storm_check`, amd64's.
const STORM: u32 = 1 << 22;

/// The words a preset may hold and the check each one asks for.
const REQUESTS: [(&[u8], u32); 23] = [
    (b"selftest=trap", TRAP),
    (b"selftest=uart", UART),
    (b"selftest=clock", CLOCK),
    (b"selftest=kthread", KTHREAD),
    (b"selftest=taskq", TASKQ),
    (b"selftest=vio", VIO),
    (b"selftest=mpstress", MPSTRESS),
    (b"selftest=fb", FB),
    (b"selftest=wscons", WSCONS),
    (b"selftest=tpm", TPM),
    (b"selftest=special", SPECIAL),
    (b"selftest=fpu", FPU),
    (b"selftest=intr", INTR),
    (b"selftest=pci", PCI),
    (b"selftest=iretq", IRETQ),
    (b"selftest=disk", DISK),
    (b"selftest=com", COM),
    (b"selftest=sysret", SYSRET),
    (b"selftest=tlb", TLB),
    (b"selftest=acpilock", ACPILOCK),
    (b"selftest=dump", DUMP),
    (b"selftest=silent", SILENT),
    (b"selftest=storm", STORM),
];

/// The checks this boot was asked for.
static REQUESTED: AtomicU32 = AtomicU32::new(0);

/// Sets the requests of `words`: `selftest=trap` asks for the fatal
/// [`dev::trap_bad_access`], which a plain boot must not run.
fn parse_bootargs(words: &[u8]) {
    for (word, bit) in REQUESTS {
        if words.windows(word.len()).any(|w| w == word) {
            REQUESTED.fetch_or(bit, Ordering::Relaxed);
        }
    }
}

/// [`PRESET`]'s initial value: the magic, then a zeroed slot.
const fn preset_init(magic: [u8; 16]) -> [AtomicU8; PRESET_MAGIC.len() + PRESET_SLOT] {
    let mut p = [const { AtomicU8::new(0) }; PRESET_MAGIC.len() + PRESET_SLOT];
    let mut i = 0;
    while i < magic.len() {
        p[i] = AtomicU8::new(magic[i]);
        i += 1;
    }
    p
}

/// The words of a preset slot: its bytes up to the first NUL.
fn preset_words(slot: &[u8]) -> &[u8] {
    let end = slot.iter().position(|&b| b == 0).unwrap_or(slot.len());
    &slot[..end]
}

/// Applies the self-test preset ([`PRESET`]): takes its words, each byte swapped with 0 (the
/// slot reads empty afterwards), and sets their requests. Called once by the boot glue, on the
/// boot processor, before the other processors start: the only way a self-test is asked for.
pub fn preset_apply() {
    let mut slot = [0u8; PRESET_SLOT];
    for (b, cell) in slot.iter_mut().zip(&PRESET[PRESET_MAGIC.len()..]) {
        *b = cell.swap(0, Ordering::Relaxed);
    }
    parse_bootargs(preset_words(&slot));
}

/// Whether this boot was asked for `bit`.
fn requested(bit: u32) -> bool {
    REQUESTED.load(Ordering::Relaxed) & bit != 0
}

/// Whether the preset asked for the kernel's frame buffer check (`selftest=fb`).
pub fn fb_requested() -> bool {
    requested(FB)
}

/// Whether the preset asked for the kernel's `wscons_grid` (`selftest=wscons`).
pub fn wscons_requested() -> bool {
    requested(WSCONS)
}

/// Whether the preset asked for `tpm_selftest` (`selftest=tpm`).
pub fn tpm_requested() -> bool {
    requested(TPM)
}

/// Whether the preset asked for [`sched::mpstress`].
pub fn mpstress_requested() -> bool {
    requested(MPSTRESS)
}

/// Whether the preset asked for [`net::vio_check`].
pub fn vio_requested() -> bool {
    requested(VIO)
}

/// Whether the preset asked for [`sched::taskq_check`].
pub fn taskq_requested() -> bool {
    requested(TASKQ)
}

/// Whether the preset asked for [`sched::kthread_pingpong`].
pub fn kthread_requested() -> bool {
    requested(KTHREAD)
}

/// Whether the preset asked for [`time::clock_check`].
pub fn clock_requested() -> bool {
    requested(CLOCK)
}

/// Whether the preset asked for [`dev::uart_echo`].
pub fn uart_requested() -> bool {
    requested(UART)
}

/// Whether the preset asked for [`dev::trap_bad_access`].
pub fn trap_requested() -> bool {
    requested(TRAP)
}

/// Whether the preset asked for `com::com_check`.
pub fn com_requested() -> bool {
    requested(COM)
}

/// Whether the preset asked for `dev::special_stacks`.
pub fn special_requested() -> bool {
    requested(SPECIAL)
}

/// Whether the preset asked for `fpu::fpu_check`.
pub fn fpu_requested() -> bool {
    requested(FPU)
}

/// Whether the preset asked for `pci::pci_check`.
pub fn pci_requested() -> bool {
    requested(PCI)
}

/// Whether the preset asked for `disk::disk_check`.
pub fn disk_requested() -> bool {
    requested(DISK)
}

/// Whether the preset asked for [`sched::keep_acpi_lock`].
pub fn acpilock_requested() -> bool {
    requested(ACPILOCK)
}

/// Whether the preset asked for `ipi::silence_one`.
pub fn silent_requested() -> bool {
    REQUESTED.load(Ordering::Relaxed) & SILENT != 0
}

/// Whether the preset asked for `mem::dump_marks`.
pub fn dump_requested() -> bool {
    requested(DUMP)
}

/// Whether the preset asked for `intr::intr_check`.
pub fn intr_requested() -> bool {
    requested(INTR)
}

/// Whether the preset asked for init's first way out to be refused.
pub fn iretq_requested() -> bool {
    requested(IRETQ)
}

/// Whether the preset asked for the way out to an address that no program has to be said.
pub fn sysret_requested() -> bool {
    requested(SYSRET)
}

/// Whether the preset asks for `selftest=tlb` (amd64's).
pub fn tlb_requested() -> bool {
    requested(TLB)
}

/// Whether the preset asks for `selftest=storm` (amd64's).
pub fn storm_requested() -> bool {
    requested(STORM)
}

/// The numbers of the running CPUs, the boot CPU's first (`CPU_INFO_FOREACH`,
/// `CPU_IS_RUNNING`).
fn running_cpus() -> impl Iterator<Item = usize> {
    hal::cpu::cores()
        .map(hal::cpu::CpuCore::number)
        .filter(|&n| crate::sched::cpu_is_running(n))
}

/// `curproc`, proc0, for the checks `main` runs on its own thread; `None` on another.
fn main_thread() -> Option<&'static Thread<Kern>> {
    let p: &'static Thread<Kern> = &PROC0;
    (hal::cpu::thread::current_addr() == ptr::from_ref(p).addr()).then_some(p)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::format;

    use super::*;

    /// The requests and the preset are the process's: one test at a time.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn preset_words_stop_at_the_first_nul() {
        assert_eq!(preset_words(b"selftest=trap\0\0\0"), b"selftest=trap");
        assert_eq!(preset_words(&[0; PRESET_SLOT]), b"");
        assert_eq!(preset_words(b"selftest=vio"), b"selftest=vio");
    }

    #[test]
    fn preset_apply_takes_what_the_image_builder_wrote() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for (cell, m) in PRESET.iter().zip(PRESET_MAGIC) {
            assert_eq!(cell.load(Ordering::Relaxed), m);
        }
        let slot = &PRESET[PRESET_MAGIC.len()..];
        assert!(slot.iter().all(|c| c.load(Ordering::Relaxed) == 0));
        // An empty slot asks for nothing.
        preset_apply();
        assert_eq!(REQUESTED.load(Ordering::Relaxed), 0);
        // What the image builder writes for `--selftest taskq`.
        for (cell, b) in slot.iter().zip(b"selftest=taskq") {
            cell.store(*b, Ordering::Relaxed);
        }
        preset_apply();
        assert!(taskq_requested());
        assert!(!trap_requested() && !kthread_requested());
        assert!(slot.iter().all(|c| c.load(Ordering::Relaxed) == 0));
        REQUESTED.store(0, Ordering::Relaxed);
    }

    #[test]
    fn each_word_asks_for_its_own_check() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let asked: [(&str, fn() -> bool); 23] = [
            ("trap", trap_requested),
            ("uart", uart_requested),
            ("clock", clock_requested),
            ("kthread", kthread_requested),
            ("taskq", taskq_requested),
            ("vio", vio_requested),
            ("mpstress", mpstress_requested),
            ("fb", fb_requested),
            ("wscons", wscons_requested),
            ("tpm", tpm_requested),
            ("special", special_requested),
            ("fpu", fpu_requested),
            ("intr", intr_requested),
            ("pci", pci_requested),
            ("iretq", iretq_requested),
            ("disk", disk_requested),
            ("com", com_requested),
            ("sysret", sysret_requested),
            ("tlb", tlb_requested),
            ("acpilock", acpilock_requested),
            ("dump", dump_requested),
            ("silent", silent_requested),
            ("storm", storm_requested),
        ];
        for (word, _) in asked {
            REQUESTED.store(0, Ordering::Relaxed);
            parse_bootargs(format!("selftest={word}").as_bytes());
            for (other, f) in asked {
                assert_eq!(f(), other == word, "selftest={word} and {other}");
            }
        }
        REQUESTED.store(0, Ordering::Relaxed);
        parse_bootargs(b"selftest=nothing trap");
        assert_eq!(REQUESTED.load(Ordering::Relaxed), 0);
    }
}
/* </TESTS> */
