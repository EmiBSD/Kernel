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
//! ## Deviations
//! - The `/t` thread trace, `stacktrace_save_at` and `stacktrace_save_utrace` are not ported:
//!   `trace/t` is a visible stub that answers "not found".
//! - No symbol table in memory yet (`db_search_symbol`, `db_printsym`): every frame prints
//!   its return addresses as numbers, as the C does for an address without a symbol, and the
//!   "--- interrupt ---" / "--- trap ---" markers, which hinge on symbol names, cannot appear.
//!   `cargo xtask symbolize` turns the addresses into names offline.
//! - A word that faults ends the trace (U28): in the debugger with the C's lines (the trap's
//!   `attempt to access user address 0x8 from EL1` for a user address, naming the address
//!   that faulted, then `Faulted in DDB; continuing...`), and back to the prompt, as the C's
//!   `db_read_bytes` fault does through `db_recover`'s `longjmp`; outside it (a panic's
//!   trace) silently. A fault at a kernel address, which the C does not recover, ends the trace
//!   too, with the second line only. With no thread running on the CPU (`ci_curpcb` null:
//!   `boot -d`'s session at `initarm`, a CPU before its idle thread) nothing is armed and the
//!   word is a plain load, as the C's: only a fault in `trace ADDR` there is not recovered (the
//!   trap enters the debugger again, then panics; the C recovers it through `db_recover`).
//!   On a CPU without PAN a user word that is mapped does not fault: it is read, as in the C.
//! - `count` is the number of frames. The C decrements it twice a frame (`while (count--)` and
//!   `--count`), so `trace ,4` prints two and an odd count never meets 0
//!   (docs/OPENBSD_BUGS.md, row 1183). A negative count is no limit, as the C's `-1`, and wraps
//!   around where the C's overflows (row 1167).
//! - With `/u` a chain goes from the kernel's frames to the user's once: a user's frame that
//!   leads back to a frame of the kernel's from which the chain comes down again ends the trace
//!   (`Bad user frame pointer`). The C compares two frames only on the same side, so a user
//!   process whose frame names a kernel frame above it makes `trace/u` turn for ever (row 1183).
//!
//! ## Redesign
//! - The words of the stack come through `hal::cpu::trap::DbCallToken::peek`, one load run as a
//!   ddb `call` is, at the session's interrupt depth; the fault ends the walk as an `Err`, and
//!   the caller says it once.
//! - The lines go to a `core::fmt::Write`, which fails once the operator answered `q`: that ends
//!   the walk too, where the C's `db_error` leaves it by its `longjmp`.
//! - The registers are a copy taken from the debugger's state before the first word is read.

use core::fmt::Write;

use hal::cpu::trap::Faulted;

use super::machdep::DbExpr;
use crate::base::prf::unported;
use crate::ddb::command::db_call_token;
use crate::ddb::peek::Stopped;
use crate::ddb::var::Ddb;

/// `INKERNEL(va)`.
fn inkernel(va: usize) -> bool {
    va & (1 << 63) != 0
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

    if modif.contains(&b't') {
        let _ = unported!("tfind (trace /t)");
        let _ = pr.write_str("not found\n");
        return;
    }

    let token = db_call_token();
    // `db_get_value(addr, 8, 0)`: a word of a frame chain, or at the address the operator gave.
    let word = |addr: usize| token.peek(addr).map(|w| w as usize);
    let walked = if have_addr {
        word(addr)
            .and_then(|frame| Ok((frame, word(addr.wrapping_add(8))?)))
            .map_err(Stopped::Fault)
            .and_then(|(frame, lr)| walk(&word, frame, lr, count, kernel_only, pr))
    } else {
        let regs = ddb.with(|s| s.regs);
        walk(&word, regs.frame(), regs.pc(), count, kernel_only, pr)
    };
    // In the debugger, the C's lines: the trap's for a user address, then `db_error`'s.
    if let Err(Stopped::Fault(fault)) = walked
        && hal::cpu::db_active()
    {
        let _ = write!(pr, "{fault}Faulted in DDB; continuing...\n");
    }
}

/// Prints the frames from `frame`, whose function was called from `lr`, with the stack's words
/// from `word`. It ends by itself whatever the words are: the frames of a side go up, and the
/// chain comes down from the kernel's to the user's once.
fn walk(
    word: &dyn Fn(usize) -> Result<usize, Faulted>,
    mut frame: usize,
    mut lr: usize,
    mut count: DbExpr,
    kernel_only: bool,
    pr: &mut dyn Write,
) -> Result<(), Stopped> {
    // The chain came down from the kernel's frames to the user's.
    let mut left_kernel = false;
    while count != 0 && frame != 0 {
        let lastlr = lr;
        lr = word(frame.wrapping_add(8))?;

        // No symbol: name == NULL.
        writeln!(pr, "{lastlr:x} at {:#x}", lr.wrapping_sub(4))?;

        let lastframe = frame;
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
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::fmt;
    use std::collections::BTreeMap;
    use std::string::String;

    use hal::cpu::trap::FaultCause;

    use super::*;

    /// The kernel half's first address.
    const K: usize = 0xffff_ff80_0000_0000;

    /// The trace of a chain of frames at `frames` (each its address, the next frame and the
    /// return address) from the first, `count` at most; a word of no frame faults.
    fn trace(frames: &[(usize, usize, usize)], count: DbExpr, kernel_only: bool) -> String {
        let mut out = String::new();
        if let Err(Stopped::Fault(f)) = walk_on(frames, count, kernel_only, &mut out) {
            out.push_str(&std::format!("fault {:#x}\n", f.far));
        }
        out
    }

    /// [`walk`] over `frames`, to `pr`.
    fn walk_on(
        frames: &[(usize, usize, usize)],
        count: DbExpr,
        kernel_only: bool,
        pr: &mut dyn Write,
    ) -> Result<(), Stopped> {
        let mut words = BTreeMap::new();
        for &(at, next, lr) in frames {
            words.insert(at, next);
            words.insert(at + 8, lr);
        }
        let word = |a: usize| {
            words.get(&a).copied().ok_or(Faulted {
                cause: FaultCause::Abort,
                esr: 0,
                far: a as u64,
                elr: 0,
            })
        };
        walk(&word, frames[0].0, 0x1004, count, kernel_only, pr)
    }

    /// The operator, who answers `q` after so many lines: the writer refuses, as ddb's.
    struct Quits(usize);

    impl Write for Quits {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 = self
                .0
                .checked_sub(s.matches('\n').count())
                .ok_or(fmt::Error)?;
            Ok(())
        }
    }

    /// A line for each frame, `count` of them; the end of the chain, a frame that goes back and
    /// a word that faults end the trace.
    #[test]
    fn the_chain_is_walked_to_its_end() {
        let three = [
            (K + 0x100, K + 0x200, 0x2004),
            (K + 0x200, K + 0x300, 0x3004),
            (K + 0x300, 0, 0x4004),
        ];
        let all = "1004 at 0x2000\n2004 at 0x3000\n3004 at 0x4000\n";
        assert_eq!(trace(&three, -1, true), all);
        assert_eq!(trace(&three, 256, true), all);
        assert_eq!(trace(&three, 0, true), "");
        assert_eq!(trace(&three, 1, true), "1004 at 0x2000\n");
        assert_eq!(trace(&three, 2, true), "1004 at 0x2000\n2004 at 0x3000\n");
        assert_eq!(trace(&three, 3, true), all);
        assert_eq!(trace(&three, 4, true), all);
        // No limit.
        assert_eq!(trace(&three, DbExpr::MIN, true), all);

        let back = [(K + 0x100, K + 0x100, 0x2004)];
        assert_eq!(
            trace(&back, -1, true),
            "1004 at 0x2000\nBad frame pointer: 0xffffff8000000100\n"
        );
        let torn = [(K + 0x100, K + 0x200, 0x2004)];
        assert_eq!(
            trace(&torn, -1, true),
            "1004 at 0x2000\nfault 0xffffff8000000208\n"
        );
    }

    /// The user's frames are walked with `/u` only.
    #[test]
    fn the_kernel_s_frames_end_at_the_user_s() {
        let both = [
            (K + 0x100, 0x7000, 0x2004),
            (0x7000, 0x8000, 0x3004),
            (0x8000, 0x7000, 0x4004),
        ];
        assert_eq!(trace(&both, -1, true), "1004 at 0x2000\nend of kernel\n");
        assert_eq!(
            trace(&both, -1, false),
            "1004 at 0x2000\n2004 at 0x3000\n3004 at 0x4000\nBad user frame pointer: 0x7000\n"
        );
    }

    /// A user's frame that names a kernel frame: the chain comes back to the kernel's frames once
    /// at most, so a circle of the two ends by itself, and the C's does not.
    #[test]
    fn a_chain_that_goes_round_ends() {
        // The kernel's last frame to the user's, which leads back to it.
        let round = [(K + 0x100, 0x7000, 0x2004), (0x7000, K + 0x100, 0x3004)];
        assert_eq!(
            trace(&round, -1, false),
            "1004 at 0x2000\n2004 at 0x3000\n3004 at 0x2000\nBad user frame pointer: 0x7000\n"
        );
        assert_eq!(trace(&round, -1, true), "1004 at 0x2000\nend of kernel\n");
        // From a user's frame, the kernel's and back is one way down.
        let user = [
            (0x7000, K + 0x100, 0x2004),
            (K + 0x100, 0x8000, 0x3004),
            (0x8000, 0, 0x4004),
        ];
        assert_eq!(
            trace(&user, -1, false),
            "1004 at 0x2000\n2004 at 0x3000\n3004 at 0x4000\n"
        );
    }

    /// The operator's `q` ends the walk, not its lines alone.
    #[test]
    fn the_operator_s_q_ends_the_walk() {
        let three = [
            (K + 0x100, K + 0x200, 0x2004),
            (K + 0x200, K + 0x300, 0x3004),
            (K + 0x300, 0, 0x4004),
        ];
        let pr = &mut Quits(1);
        assert!(matches!(walk_on(&three, -1, true, pr), Err(Stopped::Fmt)));
        assert!(walk_on(&three, -1, true, &mut Quits(3)).is_ok());
    }

    /// `/t` is a stub that says so, and a trace that faults says why only in the debugger.
    #[test]
    fn the_thread_trace_is_not_ported() {
        let mut out = String::new();
        let ddb = &Ddb::new();
        db_stack_trace_print(ddb, 0, false, -1, b"t", &mut out);
        assert_eq!(out, "not found\n");
        // No register: an empty chain.
        db_stack_trace_print(ddb, 0, false, -1, b"", &mut out);
        assert_eq!(out, "not found\n");
    }
}
/* </TESTS> */
