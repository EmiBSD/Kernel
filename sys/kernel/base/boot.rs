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

/*
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2021 Mark Kettenis <kettenis@openbsd.org>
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
//! `boot(9)` on arm64: how the system goes down once `reboot()` (or ddb's `boot reboot`)
//! asked it to: the file systems synced once, then a power-off, a halt or a reset as `howto`
//! (`<sys/reboot.h>`'s `RB_*`) says, by psci(4)'s functions in the kernel's two slots
//! (`kernel::base::reboot::{powerdownfn, cpuresetfn}`).
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//!
//! The C's two labels are two functions: [`boot`]'s steps up to `haltsys`'s
//! `config_suspend_all` are `go_down`, `haltsys` from the halt message on is `haltsys`, and
//! `doreset` is `doreset`; `RB_RESET` jumps to the last, a cold system to the second's start.
//! amd64's `boot()` is N10's and goes beside this one under its own `cfg`: the C writes two
//! functions (amd64's has an ACPI S5 prologue, a halt IPI, `acpi_powerdown`, `cnpollc` and
//! `cpu_reset`), not one skeleton with hooks.
//!
//! ## Deviations
//! - Under feature `qemu`, the wait for a key after "The operating system has halted" is the
//!   emulator's exit with the failure status (`hal::cpu::qemu::exit`), which `xtask smoke`
//!   checks after a panic (LZ's, kept).
//! - With no thread on the CPU, which the C cannot have there (`reboot`'s `KASSERT` covers it
//!   only under `diagnostic`), the sync is skipped (LZ's, kept).
//! - The variables savecore(8) reads ([`DUMPMAG`], [`DUMPSIZE`], [`DUMPLO`], with `dumpdev`,
//!   `version`, `time_second` and `panicstr`) are not exported under their C names: savecore
//!   finds them with `kvm_nlist(3)`, and the image's symbols are Rust's (no file of the
//!   kernel crate may write `no_mangle`). Inherited; arm64 writes no dump for savecore to read
//!   anyway (below).
//!
//! ## Redesign
//! - N7.boot9: LZ's `boot()` of `bsd`'s `arch/arm64/arm64/machdep.rs` (reached through the
//!   `MachineBoot` bridge since N4.8a) is the kernel's, generic over the process glue for
//!   `vfs_shutdown(curproc)` (`G::with_curproc`); `reboot` calls it directly on the arm64
//!   target, and the bridge is compiled for amd64 and the host only. `waittime` moves with
//!   it ([`WAITTIME`]); `cold` and `boothowto` are `kernel::base::reboot`'s.
//! - `resettodr()` (LZ: `unported!`, its routine ported, `kern_time.rs`) is the kernel's
//!   (`kernel::time::resettodr`): the time written once to the best clock chip (on QEMU
//!   efi0's `SetTime`) when the system syncs on the way down and the time is not bad.
//! - `if_downall()` (LZ: `unported!`, its routine ported, `if_.rs`) is the kernel's
//!   (`kernel::net::if_::if_downall`): every interface that is up is taken down and its
//!   driver told (`SIOCSIFFLAGS`), under the net lock, after a non-cold panic too, as the C.
//! - `uvm_shutdown()` (LZ: `unported!`; `bsd`'s `vm_bsd.rs` had it) is the kernel's
//!   (`kernel::vm::page::uvm_shutdown`, `smr_flush`): a sleep until the SMR thread ran a
//!   grace period, nothing after a panic or in ddb. Then `splhigh()`, which LZ left as a
//!   comment ("M4"): interrupts blocked from here to the end, never lowered (the guard is
//!   kept in `boot`'s frame), so the power-down handlers that follow poll, as `cold = 1`
//!   tells them.
//! - `dumpsys()` and `dumpconf()`, which LZ never ported (it reported `dumpsys` here and
//!   `dumpconf (machdep.c)` in arm64's `autoconf.rs` as unported), are written from the C
//!   (`arm64/machdep.c:511-779`, the user's U19 and U25 of 2026-11-28): [`dumpconf`] asks the
//!   dump partition's size once at boot (`bdevsw[].d_psize`, the `Devsw` bridge's
//!   `bdev_psize`) and places the dump at its end; `dumpsys` (`RB_DUMP`: a panic, ddb's
//!   `boot dump`/`boot crash`) asks again while `dumpsize` is 0, which on arm64 it always is:
//!   `cpu_dump_mempagecnt` returns 0, `cpu_dump` is `ENOSYS` (its header build and write are
//!   `#if 0` in the C) and the memory loop is `#if 0`, so arm64's C writes no page of memory
//!   and prints "dump to dev M,m not possible" (nothing without a dump device), as real
//!   OpenBSD 8.0 does. Every line of the C after that test is kept, unreached as there. The
//!   dump that writes memory is amd64's alone (N10).
//! - `config_suspend_all(DVACT_POWERDOWN)` (LZ: `unported!`, its routine ported,
//!   `subr_autoconf.rs`) is the kernel's (`kernel::dev::autoconf`): every device under
//!   mainbus told the system powers down (sd(4) flushes a dirty cache and, with
//!   `RB_POWERDOWN` in `boothowto`, stops the disk; pci(4) puts its functions in their
//!   lowest power state where acpi(4) asked it to), on the cold path too (the user's U20:
//!   as the C, over a tree a panic may have cut in the middle of an attach); its answer is
//!   ignored, as the C's.
//! - `doreset` ends in the C's `for (;;) continue;` where LZ parked the CPU with `bsd`'s
//!   `Machine::halt` (a masked `wfi`): reached only when the reset failed.

use core::sync::atomic::{AtomicI32, Ordering};

use core::sync::atomic::AtomicI64;

use hal::cpu::intr::{SplGuard, splhigh};
use hal::vm::param::ptoa;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, major, minor};
use sysdefs::proc::reboot::{
    RB_DUMP, RB_HALT, RB_NOSYNC, RB_POWERDOWN, RB_RESET, RB_TIMEBAD, RB_USERREQ,
};

use super::prf::printf;
use super::reboot::{BOOTHOWTO, COLD, cpuresetfn, powerdownfn};
use crate::dev::autoconf::config_suspend_all;
use crate::dev::device::DVACT_POWERDOWN;
use crate::dev::disk::DUMPDEV;
use crate::fs::bio::{DEV_BSHIFT, NODEV};
use crate::fs::spec::devsw;
use crate::fs::subr::vfs_shutdown;
use crate::net::if_::if_downall;
use crate::proc::ProcGlue;
use crate::time::clock::delay;
use crate::time::resettodr;
use crate::vm::page::uvm_shutdown;

/// `DEV_BSIZE`: the bytes of a disk block (`<sys/param.h>`).
const DEV_BSIZE: usize = 1 << DEV_BSHIFT;

/// `ALIGN(sizeof(kcore_seg_t))` (`<sys/kcore.h>`: two `u_int32_t`, `c_midmag` and `c_size`,
/// aligned to arm64's `long`).
const KCORE_SEG_ALIGNED: usize = 8;

/// `sizeof(phys_ram_seg_t)` (`<sys/kcore.h>`: a `paddr_t` start and a `psize_t` size).
const PHYS_RAM_SEG_SIZE: usize = 16;

/// `mem_cluster_cnt`: the memory clusters a dump would describe. arm64's C never fills
/// `mem_clusters[]` (no writer in `arch/arm64`), so the count is 0 for ever.
const MEM_CLUSTER_CNT: usize = 0;

/// `waittime`: below zero until the file systems were synced on the way down, so a `boot`
/// entered again (a panic inside the sync) does not sync twice.
static WAITTIME: AtomicI32 = AtomicI32::new(-1);

/// `dumpmag`: the magic number of a dump (needed by /sbin/savecore).
pub static DUMPMAG: u64 = 0x8fca_0101;

/// `dumpsize`: the dump's size in pages, without its headers (needed by /sbin/savecore).
pub static DUMPSIZE: AtomicI32 = AtomicI32::new(0);

/// `dumplo`: the dump's first block in the dump partition (needed by /sbin/savecore).
pub static DUMPLO: AtomicI64 = AtomicI64::new(0);

/// `boot(9)`: halts, powers off or resets the machine as `howto` says. Never returns.
pub fn boot<G: ProcGlue>(howto: i32) -> ! {
    if howto & RB_RESET != 0 {
        doreset()
    }
    // The spl the way down raised, if it did, is never lowered: the guard lives in this
    // frame, which does not return.
    let (howto, _spl) = go_down::<G>(howto);
    haltsys(howto)
}

/// `boot` from its start to `haltsys`'s `config_suspend_all` included: on a cold system only
/// `RB_HALT` (unless the user asked) and the devices' power-down; otherwise the flags kept,
/// the sync once, the clock chip, the interfaces, SMR, the spl, `cold` and the dump first.
/// The `howto` to end with, and the raised spl's guard for the caller to keep.
fn go_down<G: ProcGlue>(howto: i32) -> (i32, Option<SplGuard>) {
    let mut howto = howto;
    let spl = if COLD.load(Ordering::Relaxed) {
        if howto & RB_USERREQ == 0 {
            howto |= RB_HALT;
        }
        None
    } else {
        BOOTHOWTO.store(howto, Ordering::Relaxed);
        if howto & RB_NOSYNC == 0 && WAITTIME.load(Ordering::Relaxed) < 0 {
            WAITTIME.store(0, Ordering::Relaxed);
            G::with_curproc(|p| {
                if let Some(p) = p {
                    vfs_shutdown(p);
                }
            });

            if howto & RB_TIMEBAD == 0 {
                resettodr();
            } else {
                printf(format_args!("WARNING: not updating battery clock\n"));
            }
        }
        if_downall();

        uvm_shutdown();
        let spl = splhigh();
        COLD.store(true, Ordering::Relaxed);

        if howto & RB_DUMP != 0 {
            dumpsys::<G>();
        }
        Some(spl)
    };

    // haltsys:
    let _ = config_suspend_all(DVACT_POWERDOWN);
    (howto, spl)
}

/// `haltsys`, from the halt on: with `RB_HALT` the power-off `RB_POWERDOWN` asks for, then
/// the halt message and a key; then `doreset`.
fn haltsys(howto: i32) -> ! {
    if howto & RB_HALT != 0 {
        if howto & RB_POWERDOWN != 0 {
            printf(format_args!("\nAttempting to power down...\n"));
            delay(500_000);
            if let Some(powerdown) = powerdownfn() {
                powerdown();
            }
        }

        printf(format_args!("\n"));
        printf(format_args!("The operating system has halted.\n"));
        printf(format_args!("Please press any key to reboot.\n\n"));
        #[cfg(feature = "qemu")]
        {
            hal::cpu::qemu::exit(hal::cpu::qemu::ExitStatus::Failure)
        }
        #[cfg(not(feature = "qemu"))]
        {
            let _ = hal::cons::cngetc();
        }
    }
    doreset()
}

/// `doreset`: the machine's reset, then, if it returned, a spin for ever.
fn doreset() -> ! {
    printf(format_args!("rebooting...\n"));
    delay(500_000);
    if let Some(cpureset) = cpuresetfn() {
        cpureset();
    }
    printf(format_args!("reboot failed; spinning\n"));
    loop {
        core::hint::spin_loop();
    }
}

/// `ctod(x)`: `x` pages in `DEV_BSIZE` disk blocks.
fn ctod(pages: u64) -> Daddr {
    (ptoa(pages as usize) / DEV_BSIZE) as Daddr
}

/// `cpu_dump()`: writes the machine-dependent headers of a dump. arm64's C builds the segment
/// and `cpu_kcore_hdr_t` headers in a block and returns `ENOSYS` without writing them (the
/// write is `#if 0`), so nothing is built here either.
fn cpu_dump() -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}

/// `dumpconf()`: places the dump at the end of the dump partition, past room for a label in
/// its first page, if it fits: `dumplo` and `dumpsize` (pages, headers excluded). Called by
/// `diskconf` once the root is chosen, and by `dumpsys` while `dumpsize` is 0. Nothing when
/// there is no dump device, the partition has no size or is too small.
pub fn dumpconf<G: ProcGlue>() {
    let dumpdev = DUMPDEV.load(Ordering::Relaxed);
    if dumpdev == NODEV {
        return;
    }
    let nblks = devsw::<G>().bdev_psize(dumpdev);
    if nblks == 0 || nblks <= ctod(1) {
        return;
    }

    let dumpblks = cpu_dumpsize();
    if dumpblks < 0 {
        return;
    }
    let dumpblks = Daddr::from(dumpblks) + ctod(cpu_dump_mempagecnt());

    // If dump won't fit (incl. room for possible label), punt.
    if dumpblks > nblks - ctod(1) {
        return;
    }

    // Put dump at end of partition.
    DUMPLO.store(nblks - dumpblks, Ordering::Relaxed);

    // dumpsize is in page units, and doesn't include headers.
    DUMPSIZE.store(cpu_dump_mempagecnt() as i32, Ordering::Relaxed);
}

/// `dumpsys()`: the dump `RB_DUMP` asks for, to the dump device: nothing without one;
/// otherwise the place asked for again while `dumpsize` is 0 (a panic during
/// autoconfiguration), and the line saying why not when there is no room. arm64's C writes
/// no memory (the module's redesign), so it always ends at that line.
fn dumpsys<G: ProcGlue>() {
    let dumpdev = DUMPDEV.load(Ordering::Relaxed);
    if dumpdev == NODEV {
        return;
    }

    // For dumps during autoconfiguration, if dump device has already configured...
    if DUMPSIZE.load(Ordering::Relaxed) == 0 {
        dumpconf::<G>();
    }
    let dumplo = DUMPLO.load(Ordering::Relaxed);
    if dumplo <= 0 || DUMPSIZE.load(Ordering::Relaxed) == 0 {
        printf(format_args!(
            "\ndump to dev {},{} not possible\n",
            major(dumpdev),
            minor(dumpdev)
        ));
        return;
    }
    printf(format_args!(
        "\ndumping to dev {},{} offset {dumplo}\n",
        major(dumpdev),
        minor(dumpdev)
    ));

    let psize = devsw::<G>().bdev_psize(dumpdev);
    printf(format_args!("dump "));
    if psize == -1 {
        printf(format_args!("area unavailable\n"));
        return;
    }

    // The memory clusters' transfer (MAXPHYS at a time through d_dump, from
    // blkno = dumplo + cpu_dumpsize()) is `#if 0` in arm64's C: after the headers, nothing.
    match cpu_dump() {
        Err(Errno::ENXIO) => printf(format_args!("device bad\n")),
        Err(Errno::EFAULT) => printf(format_args!("device not ready\n")),
        Err(Errno::EINVAL) => printf(format_args!("area improper\n")),
        Err(Errno::EIO) => printf(format_args!("i/o error\n")),
        Err(Errno::EINTR) => printf(format_args!("aborted from console\n")),
        Ok(()) => printf(format_args!("succeeded\n")),
        Err(error) => printf(format_args!("error {}\n", error as i32)),
    }
    printf(format_args!("\n\n"));
    delay(5_000_000); // 5 seconds
}

/// `cpu_dumpsize()`: the dump's machine-dependent headers in disk blocks: 1 when the segment
/// header and the memory clusters' descriptors fit one block, else -1.
fn cpu_dumpsize() -> i32 {
    let size = KCORE_SEG_ALIGNED + (MEM_CLUSTER_CNT * PHYS_RAM_SEG_SIZE).next_multiple_of(8);
    if size.next_multiple_of(DEV_BSIZE) != DEV_BSIZE {
        return -1;
    }
    1
}

/// `cpu_dump_mempagecnt()`: the pages of memory a dump holds: none on arm64.
fn cpu_dump_mempagecnt() -> u64 {
    0
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `boot` itself never returns and ends in the process-wide reset slot: its steps before
    // the end (`go_down`) are tested here; the warm order (sync, clock chip, interfaces, SMR,
    // spl) is read against machdep.c:408-463 and run by the smokes.

    use super::*;
    use crate::fs::testfs::{self, TestGlue};
    use crate::testutil;

    /// A cold system (`cold` is still set in the kernel's test process: nothing clears it)
    /// goes straight to `haltsys` (machdep.c:413-416): `RB_HALT` added unless the user asked,
    /// `boothowto` and `waittime` untouched, no spl raised; `haltsys`'s
    /// `config_suspend_all(DVACT_POWERDOWN)` (:440) still tells every device under mainbus,
    /// once each, a bus after its children.
    #[test]
    fn a_cold_system_halts_unless_the_user_asked_and_keeps_its_flags() {
        let (_machine, _child, kids) = crate::dev::autoconf::tests::powerdown_machine();
        assert!(COLD.load(Ordering::Relaxed));
        let howto_before = BOOTHOWTO.load(Ordering::Relaxed);
        let (howto, spl) = go_down::<TestGlue>(RB_DUMP);
        assert_eq!(howto, RB_DUMP | RB_HALT);
        assert!(spl.is_none());
        let pd = DVACT_POWERDOWN;
        assert_eq!(
            crate::dev::autoconf::tests::take_log(),
            [
                std::format!("activate tpc0 {pd}"),
                std::format!("activate tpc1 {pd}"),
                std::format!("activate tpc2 {pd}"),
                std::format!("activate tpd0 {pd}"),
            ]
        );
        let (howto, spl) = go_down::<TestGlue>(RB_USERREQ);
        assert_eq!(howto, RB_USERREQ);
        assert!(spl.is_none());
        assert_eq!(BOOTHOWTO.load(Ordering::Relaxed), howto_before);
        assert_eq!(WAITTIME.load(Ordering::Relaxed), -1);
        drop(kids);
    }

    /// The dump's places, with the device's size: `dumpconf` (machdep.c:597-621).
    fn dumpconf_with(dumpdev: i32, blocks: Daddr) -> (i64, i32) {
        DUMPDEV.store(dumpdev, Ordering::Relaxed);
        DUMPLO.store(0, Ordering::Relaxed);
        DUMPSIZE.store(0, Ordering::Relaxed);
        testfs::set_psize(blocks);
        dumpconf::<TestGlue>();
        (
            DUMPLO.load(Ordering::Relaxed),
            DUMPSIZE.load(Ordering::Relaxed),
        )
    }

    /// `dumpconf` places nothing without a dump device, for a partition of no size, of one
    /// page or less, or that cannot be a dump area (-1: not swap); for 1000 blocks the one
    /// header block sits at the end (`dumplo` 999) and the dump holds no page
    /// (`cpu_dump_mempagecnt` is 0 on arm64). `dumpsys` says nothing without a dump device,
    /// and with one says the dump is not possible (the size is 0, and `dumpconf` is asked
    /// again). One test: `DUMPDEV`, `DUMPLO` and `DUMPSIZE` are the process's.
    #[test]
    fn dumpconf_places_the_header_at_the_end_and_dumpsys_cannot_dump() {
        let (_g, _p) = testfs::test_thread();
        let dev = sysdefs::base::types::makedev(4, 17);
        assert_eq!(dumpconf_with(NODEV, 1000), (0, 0));
        assert_eq!(dumpconf_with(dev, 0), (0, 0));
        assert_eq!(dumpconf_with(dev, -1), (0, 0));
        assert_eq!(dumpconf_with(dev, ctod(1)), (0, 0));
        assert_eq!(dumpconf_with(dev, 1000), (999, 0));

        let not_possible = testutil::printf_count("\ndump to dev 4,17 not possible\n");
        DUMPDEV.store(NODEV, Ordering::Relaxed);
        dumpsys::<TestGlue>();
        assert_eq!(
            testutil::printf_count("\ndump to dev 4,17 not possible\n"),
            not_possible
        );
        DUMPDEV.store(dev, Ordering::Relaxed);
        dumpsys::<TestGlue>();
        assert_eq!(
            testutil::printf_count("\ndump to dev 4,17 not possible\n"),
            not_possible + 1
        );
        assert_eq!(DUMPLO.load(Ordering::Relaxed), 999);
        DUMPDEV.store(NODEV, Ordering::Relaxed);
    }

    /// arm64's headers fit one block (machdep.c:758-771: no memory cluster), and the dump holds
    /// no memory (:773-777).
    #[test]
    fn the_headers_are_one_block_and_the_dump_holds_no_page() {
        assert_eq!(cpu_dumpsize(), 1);
        assert_eq!(cpu_dump_mempagecnt(), 0);
        assert_eq!(cpu_dump(), Err(Errno::ENOSYS));
        assert_eq!(ctod(1), 8);
    }
}
/* </TESTS> */
