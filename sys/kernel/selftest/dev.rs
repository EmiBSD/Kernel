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
//! The trap's and the console's checks of the boot's self-tests: a fatal kernel fault
//! (`selftest=trap`), amd64's traps with a stack of their own (`selftest=special`) and a line
//! typed at the console (`selftest=uart`).
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - [`trap_bad_access`]: the read of the unmapped address is `hal`'s probe
//!   ([`fault_read`], one load instruction), which refuses an address that is mapped; LZ
//!   dereferenced a dangling pointer, which Rust may compile to anything.
//! - [`uart_echo`]: the kernel's uio over the line's own buffer.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use hal::cpu::qemu::fault_read;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{NODEV, PAGE_SIZE};
use sysdefs::base::types::major;
use sysdefs::file::fcntl::{FNONBLOCK, FREAD, FWRITE};
use sysdefs::file::stat::S_IFCHR;
use sysdefs::file::uio::Iovec;

use crate::base::prf::{Str, printf};
use crate::dev::cons::cn_tab;
use crate::file::uio::Uio;
use crate::fs::spec::devsw;
use crate::fs::vnode::IO_NDELAY;
use crate::kern::{Kern, PROC0};
use crate::vm::km::{KD_NOWAIT, KP_NONE, KV_ANY, km_alloc};

/// Reads a kernel address that is not mapped, so the kernel takes a data abort (arm64) or a
/// page fault (amd64) in supervisor mode and the trap handler prints OpenBSD's fatal trap
/// message and panics, which `smoke` asserts. Returns only when it could not be made.
pub fn trap_bad_access() {
    // Kernel virtual space with nothing behind it: km_alloc(kv_any, kp_none) reserves it in
    // kernel_map, whose page tables exist, and maps no page.
    let Some(va) = km_alloc(PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_NOWAIT) else {
        printf(format_args!(
            "selftest: trap FAILED: no kernel virtual space\n"
        ));
        return;
    };
    printf(format_args!(
        "selftest: trap: reading unmapped kernel address {:#x}\n",
        va.as_usize()
    ));
    let seen = fault_read(va).unwrap_or(0);
    printf(format_args!(
        "selftest: trap FAILED: read {seen:#x} without a fault\n"
    ));
}

/// The two traps of amd64 that take a stack of their own: a non-maskable interrupt, which is served
/// and goes back (through the debugger, where `smoke` makes a fault on that stack before it
/// continues), and a double fault, from a push into the page under the boot stack, which is fatal.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn special_stacks() {
    printf(format_args!(
        "selftest: nmi and back {}\n",
        if hal::cpu::qemu::nmi_and_back() {
            "ok"
        } else {
            "FAILED"
        }
    ));
    hal::cpu::qemu::push_on_guard()
}

/// Opens the console's tty through the device switch, as `/dev/console` would, then reads
/// it without blocking until the line discipline hands out a line (the receive interrupt
/// fills `sc_ibuf`, the soft interrupt runs `ttyinput`) and echoes it; `smoke` sends the line.
///
/// It runs from `main` before the first context switch, so the CPU may still mask its
/// interrupts: agintc(4)'s attach puts back the state it found, as in C (ampintc(4)'s enables
/// them), and no thread trampoline has run yet.
pub fn uart_echo() {
    let Some(cp) = cn_tab() else {
        printf(format_args!("selftest: uart echo FAILED: no console\n"));
        return;
    };
    let dev = cp.cn_dev.get();
    if dev == NODEV {
        printf(format_args!(
            "selftest: uart echo FAILED: the console is not a tty\n"
        ));
        return;
    }
    let cdev = devsw::<Kern>().cdev(major(dev));
    if let Err(e) = cdev.open(dev, FREAD | FWRITE | FNONBLOCK, S_IFCHR as i32, &PROC0) {
        printf(format_args!("selftest: uart echo FAILED: open: {e:?}\n"));
        return;
    }
    // The receive interrupt is the point of the test.
    hal::cpu::intr_enable();
    printf(format_args!("selftest: uart rx interrupt armed\n"));

    let mut line = [0u8; 80];
    let mut len = 0;
    // No clock yet: a spin count long enough for the test harness to type the line.
    let mut spins: u64 = 0;
    while len < line.len() && !line[..len].contains(&b'\n') {
        let mut iov = [Iovec::default()];
        let mut uio = Uio::<Kern>::kernel_read(&mut iov, &mut line[len..], None);
        let resid = uio.uio_resid;
        match cdev.read(dev, &mut uio, IO_NDELAY) {
            Ok(()) | Err(Errno::EWOULDBLOCK) => len += resid - uio.uio_resid,
            Err(e) => {
                printf(format_args!("selftest: uart echo FAILED: read: {e:?}\n"));
                return;
            }
        }
        core::hint::spin_loop();
        spins += 1;
        if spins == 300_000_000 {
            printf(format_args!(
                "selftest: uart echo FAILED: no line received ({len} bytes so far)\n"
            ));
            return;
        }
    }
    let end = line[..len].iter().position(|&c| c == b'\n').unwrap_or(len);
    printf(format_args!("selftest: uart echo: {}\n", Str(&line[..end])));
}
/* </CODE> */
