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
 * Copyright (c) 2000, 2001 Ben Harris
 * Copyright (c) 1996 Scott K. Stevens
 *
 * Mach Operating System
 * Copyright (c) 1991,1990 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! arm64 stack traces for `ddb(4)`: `arch/arm64/arm64/db_trace.c`.
//!
//! Upstream: sys/arch/arm64/arm64/db_trace.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/db_trace.rs@e8249449d905
//!
//! Status: `wip`. Milestone M2 ports `db_stack_trace_print` for the "trace from this frame"
//! case `db_stack_dump` needs; M4 adds the trace from `ddb_regs` (a trap frame). The `/t`
//! thread trace (`tfind`, `switchframe`), `stacktrace_save_at` and `stacktrace_save_utrace`
//! arrive with the scheduler (M5).
//!
//! ## Deviations
//! - No symbol table in memory yet (`db_search_symbol`, `db_printsym`): every frame prints
//!   its return addresses as numbers, as the C does for an address without a symbol, and the
//!   "--- interrupt ---" / "--- trap ---" markers, which hinge on symbol names, cannot appear.
//!   `cargo xtask symbolize` turns the addresses into names offline.
//! - `db_get_value` reads through `kcopy` (`bsd`'s `KcopyToken`, whose contract names ddb's
//!   trace as its second holder: `sys/hal/mem/trust.rs`), so a word that faults ends the
//!   trace (U28): in the debugger with the C's lines, printed with `db_printf` (the trap's
//!   `attempt to access user address 0x8 from EL1` for a user address, naming the word that
//!   faulted, then `Faulted in DDB; continuing...`), and back to the prompt, as the C's
//!   `db_read_bytes` fault does through `db_recover`'s `longjmp`; outside it (a panic's
//!   trace) silently. LZ read the word with a plain load, which panicked on `trace 0x8`. A
//!   fault at a kernel address, which the C does not recover, ends the trace too, with the
//!   second line only. With no thread running on the CPU (`ci_curpcb` null: early boot, a
//!   CPU before its idle thread) `kcopy` answers `EFAULT`, so in the debugger the trace ends
//!   there as on a fault; a panic's own trace then (its frame chain from its own frame
//!   address, outside the debugger) is read with LZ's plain load, so a bad link there still
//!   faults in the panic, as the C's (docs/SCAFFOLDING.md, until `kcopy` has a recovery
//!   without a thread). The checks against the previous frame are the same as the C's.
//! - The C decrements `count` twice per frame (`while (count--)` and `--count`); so does
//!   this, on a signed counter, so the two behave alike at the limit.
//!
//! ## Redesign
//! - U28: `db_get_value` reads through `kcopy` and answers `None` for a word that faults (the
//!   deviation above), and the trace's fault report names the word that faulted; LZ's
//!   plain load stays for a panic's own trace with no thread running only; everything else
//!   is LZ's.

use crate::arch::arm64::arm64::db_interface::DDB_REGS;
use crate::kern::init_main::DB_ACTIVE;
use crate::kern::kern_subr::kcopy_token;
use crate::machine::db_machdep::PrFn;
use crate::unported;
use core::sync::atomic::Ordering;
use hal::cpu::trap::{FaultCause, Faulted};

/// `INKERNEL(va)`.
fn inkernel(va: usize) -> bool {
    va & (1 << 63) != 0
}

/// `db_get_value(addr, 8, 0)`: one word of the stack, or `None` when reading it faults (see
/// the module's deviations). The words are a frame chain's, or at the address the operator
/// gave `trace`: read as bytes by `kcopy`, never as a Rust object.
fn db_get_value(addr: usize) -> Option<usize> {
    if hal::cpu::curcpu().curpcb().is_null() && !DB_ACTIVE.load(Ordering::Relaxed) {
        // A panic's own trace with no thread running (early boot, a CPU before its idle
        // thread): `kcopy` has no `pcb_onfault` to recover with and answers `EFAULT`, so the
        // word is read as LZ read it (docs/SCAFFOLDING.md). In the debugger (an operator's
        // `trace ADDR`, or `trace` at `boot -d`) the word goes through `kcopy` below and the
        // trace ends there.
        // SAFETY: outside the debugger the only caller is `panic`'s `db_stack_dump`, which
        // starts at its own frame address (`Machine::frame_address()`), so the first words
        // are the panicking CPU's live stack, mapped; every next frame is the saved frame
        // pointer of the one before, which the caller checks to lie in kernel space above
        // the previous frame before reading it. A frame pointer the kernel itself corrupted
        // can still name unmapped kernel memory: that load faults in the panic (the C's
        // `db_read_bytes` does the same, a double panic), it never reads a Rust object
        // another reference is writing (the stack words are read volatile, as bytes).
        return Some(unsafe { core::ptr::read_volatile(addr as *const usize) });
    }
    let mut word = [0u8; size_of::<usize>()];
    kcopy_token()
        .kcopy_in(addr, &mut word)
        .ok()
        .map(|()| usize::from_ne_bytes(word))
}

/// The word at `addr` faulted: in the debugger, the C's lines (the trap's for a user address,
/// a data access at that word, then `db_error`'s), with `pr`; outside it, nothing.
fn db_trace_fault(addr: usize, pr: PrFn) {
    if DB_ACTIVE.load(Ordering::Relaxed) {
        let cause = if inkernel(addr) {
            FaultCause::Abort
        } else {
            FaultCause::UserAddress { exe: false }
        };
        let fault = Faulted {
            cause,
            esr: 0,
            far: addr as u64,
            elr: 0,
        };
        pr(format_args!("{fault}"));
        pr(format_args!("Faulted in DDB; continuing...\n"));
    }
}

/// `db_stack_trace_print`: prints the frames from `addr` (a `struct callframe`), or from the
/// trap frame in `ddb_regs` without an address, at most `count` of them, through `pr`.
pub fn db_stack_trace_print(addr: usize, have_addr: bool, count: usize, modif: &[u8], pr: PrFn) {
    let mut kernel_only = true;
    let mut trace_thread = false;
    for &c in modif {
        if c == b'u' {
            kernel_only = false;
        }
        if c == b't' {
            trace_thread = true;
        }
    }

    if trace_thread {
        let _ = unported!("tfind (trace /t)");
        pr(format_args!("not found\n"));
        return;
    }

    let mut frame;
    let mut lr;
    if !have_addr {
        // SAFETY: ddb_regs is read while the debugger is active, after db_ktrap wrote it.
        let regs = unsafe { DDB_REGS.get() };
        frame = regs.tf_x[29] as usize;
        lr = regs.tf_elr as usize;
    } else {
        let Some(f) = db_get_value(addr) else {
            db_trace_fault(addr, pr);
            return;
        };
        let Some(l) = db_get_value(addr.wrapping_add(8)) else {
            db_trace_fault(addr.wrapping_add(8), pr);
            return;
        };
        frame = f;
        lr = l;
    }

    let mut count = count as i64;
    loop {
        let go_on = count != 0;
        count -= 1;
        if !go_on || frame == 0 {
            break;
        }
        let lastlr = lr;
        let Some(next_lr) = db_get_value(frame.wrapping_add(8)) else {
            db_trace_fault(frame.wrapping_add(8), pr);
            break;
        };
        lr = next_lr;

        // No symbol: name == NULL.
        pr(format_args!("{lastlr:x} at {:#x}", lr.wrapping_sub(4)));
        pr(format_args!("\n"));

        let lastframe = frame;
        let Some(next) = db_get_value(frame) else {
            db_trace_fault(frame, pr);
            break;
        };
        frame = next;

        if frame == 0 {
            // end of chain
            break;
        }

        if inkernel(frame) {
            // staying in kernel
            if frame <= lastframe {
                pr(format_args!("Bad frame pointer: {frame:#x}\n"));
                break;
            }
        } else if inkernel(lastframe) {
            // switch from user to kernel
            if kernel_only {
                pr(format_args!("end of kernel\n"));
                break; // kernel stack only
            }
        } else {
            // in user
            if frame <= lastframe {
                pr(format_args!("Bad user frame pointer: {frame:#x}\n"));
                break;
            }
        }

        count -= 1;
    }
}
/* </CODE> */
