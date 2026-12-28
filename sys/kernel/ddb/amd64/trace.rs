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
//! amd64 stack traces for `ddb(4)`: `arch/amd64/amd64/db_trace.c`.
//!
//! Upstream: sys/arch/amd64/amd64/db_trace.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/db_trace.rs@e8249449d905
//!
//! ## Deviations
//! - `stacktrace_save_at` and `stacktrace_save_utrace` are not ported.
//! - `trace/t` answers "kernel lock in use" when the debugger stopped a change under that lock, as
//!   `show proc/t`: the threads' table is read through a reader of it.
//! - No symbol table in memory yet (`db_search_symbol`, `db_printsym`, `db_ctf_func_numargs`):
//!   a frame's function is its return address, a number, and its arguments are six, as the C has
//!   them for a function without a symbol. `cargo xtask symbolize` turns the addresses into names
//!   offline.
//! - A word that faults ends the trace: in the debugger with the C's lines
//!   (`Faulted in DDB; continuing...`), outside it (a panic's trace) silently.
//! - A function that has not made its frame yet, when the debugger was entered in it, shows its
//!   six arguments from their registers (OPENBSD_BUGS, row 1540), and its caller is found from
//!   `%rsp` whether `%rbp` was pushed or not: the first bytes at `%rip` say which (row 1541).
//! - With `/u` a chain goes from the kernel's frames to the user's once, as on arm64
//!   (OPENBSD_BUGS, row 1183): a user's frame that leads back to the kernel and down again ends
//!   the trace.
//! - A negative count is no limit, as the C's `-1`, and wraps around (OPENBSD_BUGS, row 1167).
//!
//! ## Redesign
//! - As arm64's: the words come through `DbCallToken::peek`, whose fault ends the walk as an
//!   `Err`, and `CR4_SMAP` is not cleared around it (N10.7 says what a read of a user frame needs
//!   there); the lines go to a `core::fmt::Write`; the registers are a copy.

use core::fmt::Write;

use hal::arch::current::vmparam::VM_MIN_KERNEL_ADDRESS;
use hal::cpu::thread::saved_frame_addr;
use hal::cpu::trap::Faulted;

use super::machdep::{DbExpr, DbRegs};
use crate::ddb::command::db_call_token;
use crate::ddb::peek::Stopped;
use crate::ddb::var::Ddb;
use crate::kern::Kern;
use crate::proc::tfind;

/// A word of the stack.
const WORD: usize = size_of::<usize>();

/// How many arguments a frame shows without a symbol.
const NARG: usize = 6;

/// `INKERNEL(va)`.
fn inkernel(va: usize) -> bool {
    va >= VM_MIN_KERNEL_ADDRESS
}

/// `db_stack_trace_print`: prints the frames from `addr` (a `struct callframe`), or from the
/// registers the debugger was entered with without an address, at most `count` of them (a negative
/// `count`: all), to `pr`.
pub fn db_stack_trace_print(
    ddb: &Ddb,
    addr: usize,
    have_addr: bool,
    count: DbExpr,
    modif: &[u8],
    pr: &mut dyn Write,
) {
    let kernel_only = !modif.contains(&b'u');

    // Where the thread's last switch away left its frame pointer.
    let mut parked = None;
    if modif.contains(&b't') {
        let Some(r) = hal::sync::klock::try_reader() else {
            let _ = pr.write_str("kernel lock in use\n");
            return;
        };
        parked = tfind::<Kern, _>(&r, addr as i32).and_then(saved_frame_addr);
        if parked.is_none() {
            let _ = pr.write_str("not found\n");
            return;
        }
    }

    let token = db_call_token();
    // `db_get_value(addr, 8, 0)`: a word of a frame chain, or at the address the operator gave.
    let word = |addr: usize| token.peek(addr).map(|w| w as usize);
    let walked = if have_addr {
        parked
            .map_or(Ok(addr), word)
            .and_then(|addr| Ok((addr, word(addr.wrapping_add(WORD))?)))
            .and_then(|(addr, callpc)| Ok((word(addr)?, callpc)))
            .map_err(Stopped::Fault)
            .and_then(|(frame, callpc)| walk(&word, frame, callpc, count, kernel_only, pr))
    } else {
        let regs = ddb.with(|s| s.regs);
        no_frame_yet(&word, &regs, count, pr)
            .and_then(|callpc| walk(&word, regs.frame(), callpc, count, kernel_only, pr))
    };
    // In the debugger, the C's lines: the trap's, then `db_error`'s.
    if let Err(Stopped::Fault(fault)) = walked
        && hal::cpu::db_active()
    {
        let _ = writeln!(pr, "{fault}Faulted in DDB; continuing...");
    }
}

/// Where a trace of `count` frames from the registers `regs` starts: at `%rip`; or, when that
/// function has not made its frame yet, and `%rbp` is its caller's, at the address it returns to,
/// the function itself printed here.
fn no_frame_yet(
    word: &dyn Fn(usize) -> Result<usize, Faulted>,
    regs: &DbRegs,
    count: DbExpr,
    pr: &mut dyn Write,
) -> Result<usize, Stopped> {
    let callpc = regs.pc();
    if callpc == 0 || regs.frame() == 0 || count == 0 {
        return Ok(callpc);
    }
    // Symbol not found, peek at code
    let instr = word(callpc)?;
    let retaddr = if instr & 0xffff_ffff == 0xe589_4855 {
        regs.sp() // enter: pushq %rbp, movq %rsp, %rbp
    } else if instr & 0x00ff_ffff == 0x00e5_8948 {
        regs.sp().wrapping_add(WORD) // enter+1: movq %rsp, %rbp
    } else {
        return Ok(callpc);
    };

    // We have a breakpoint before the frame is set up
    write!(pr, "{callpc:x}(")?;
    for (i, arg) in regs.args().into_iter().enumerate() {
        write!(pr, "{}{arg:x}", if i == 0 { "" } else { "," })?;
    }
    writeln!(pr, ") at {callpc:#x}")?;
    // Frame really belongs to next callpc
    Ok(word(retaddr)?)
}

/// Prints the frames from `frame`, the one of the function that `callpc` is in, with the stack's
/// words from `word`. It ends by itself whatever the words are: the frames of a side go up, and the
/// chain comes down from the kernel's to the user's once.
fn walk(
    word: &dyn Fn(usize) -> Result<usize, Faulted>,
    mut frame: usize,
    mut callpc: usize,
    mut count: DbExpr,
    kernel_only: bool,
    pr: &mut dyn Write,
) -> Result<(), Stopped> {
    // The chain came down from the kernel's frames to the user's.
    let mut left_kernel = false;
    while count != 0 && frame != 0 {
        // No symbol: name == NULL.
        write!(pr, "{callpc:x}(")?;
        for i in 1..=NARG {
            let arg = word(frame.wrapping_sub(i * WORD))?;
            write!(pr, "{}{arg:x}", if i == 1 { "" } else { "," })?;
        }
        writeln!(pr, ") at {callpc:#x}")?;

        let lastframe = frame;
        callpc = word(frame.wrapping_add(WORD))?;
        frame = word(frame)?;

        if frame == 0 {
            // end of chain
            break;
        }

        if inkernel(frame) {
            // staying in kernel
            if frame <= lastframe {
                writeln!(pr, "Bad frame pointer: {frame:#x}")?;
                break;
            }
        } else if inkernel(lastframe) {
            // switch from user to kernel
            if kernel_only {
                writeln!(pr, "end of kernel")?;
                break; // kernel stack only
            }
            if left_kernel {
                // a second time: no chain of calls does it
                writeln!(pr, "Bad user frame pointer: {frame:#x}")?;
                break;
            }
            left_kernel = true;
        } else {
            // in user
            if frame <= lastframe {
                writeln!(pr, "Bad user frame pointer: {frame:#x}")?;
                break;
            }
        }

        count = count.wrapping_sub(1);
    }
    // `%d` of the C's: the low half.
    writeln!(pr, "end trace frame: {frame:#x}, count: {}", count as i32)?;
    Ok(())
}
/* </CODE> */
